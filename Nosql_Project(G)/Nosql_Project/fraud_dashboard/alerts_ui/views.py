from datetime import datetime, timezone
from pathlib import Path
import sys
from uuid import uuid4

from django.contrib import messages
from django.http import JsonResponse
from django.shortcuts import redirect, render

# ==================================================
# CHEMIN DU PROJET & IMPORTS
# ==================================================

NOSQL_ROOT = Path(__file__).resolve().parents[2]
if str(NOSQL_ROOT) not in sys.path:
    sys.path.insert(0, str(NOSQL_ROOT))

from Project_fraude.api.transaction_related import fetch_transactions_by_id
from Project_fraude.detection.evaluate import evaluate
from Project_fraude.detection.scoring import run_scoring
from Project_fraude.etl.load_mongo import get_mongo_db
from Project_fraude.etl.load_neo4j import get_neo4j_driver

try:
    from Project_fraude.detection.scoring import FRAUD_THRESHOLD, RULE_WEIGHTS
except ImportError:
    FRAUD_THRESHOLD = 20.0
    RULE_WEIGHTS = {
        "cycle": 40.0,
        "mule": 35.0,
        "shared_device": 25.0,
        "shared_ip": 20.0,
        "velocity_spike": 25.0,
        "dormant_high_link": 20.0,
    }

# ==================================================
# CONFIGURATION
# ==================================================

MIN_SCORE = 5

RULE_LABELS = {
    "mule": "mules",
    "cycle": "money laundering",
    "velocity_spike": "velocity spike",
    "shared_device": "shared device",
    "shared_ip": "shared IP",
    "dormant_high_link": "dormant linked account",
}


# ==================================================
# NORMALISATION DES ALERTES
# ==================================================

def _normalize_alert(alert):
    if not alert:
        return {}

    breakdown = alert.get("breakdown") or []
    items = []

    if isinstance(breakdown, dict):
        for rule, payload in breakdown.items():
            if isinstance(payload, dict):
                points = payload.get("points", RULE_WEIGHTS.get(rule, 0))
                detail = payload.get("detail")
            else:
                points = payload
                detail = None
            items.append({"rule": rule, "points": points, "detail": detail})
    elif isinstance(breakdown, list):
        items = [item for item in breakdown if isinstance(item, dict)]

    rules = [item.get("rule") for item in items if item.get("rule")]
    details = []

    for item in items:
        rule = item.get("rule")
        if not rule:
            continue
        label = RULE_LABELS.get(rule, rule)
        points = item.get("points", 0)
        detail = item.get("detail")
        if detail:
            details.append(f"{label}: {detail} (+{points})")
        else:
            details.append(f"{label} (+{points})")

    alert["rules_display"] = (
        ", ".join(dict.fromkeys(RULE_LABELS.get(r, r) for r in rules)) or "none"
    )
    alert["detail"] = " | ".join(details) if details else "No extra signal details"
    score = float(alert.get("score_risque") or 0)
    alert["is_fraud"] = (
        alert.get("severity") in {"CRITIQUE", "MOYEN"} or score >= FRAUD_THRESHOLD
    )
    return alert


# ==================================================
# NORMALISATION DES TRANSACTIONS
# ==================================================

def _normalize_transactions(transactions):
    normalized = []

    for tx in transactions or []:
        item = dict(tx)
        item["display_id"] = item.get("tx_id") or item.get("id") or "-"
        item["display_time"] = item.get("timestamp") or item.get("created_at") or "-"
        normalized.append(item)

    return normalized


# ==================================================
# 1. DETAILS D'UN COMPTE
# ==================================================

def detail_acc(request, account_id=None):
    acc_id = (account_id or request.GET.get("account_id") or "").strip()
    db = get_mongo_db()

    if not acc_id:
        if (
            request.headers.get("Accept", "").startswith("application/json")
            or request.GET.get("format") == "json"
        ):
            return JsonResponse({"error": "account_id is required"}, status=400)

        return render(
            request,
            "detail_account.html",
            {
                "account_id": "",
                "alert": {},
                "client": {},
                "transactions": [],
                "transaction_count": 0,
                "error": "No account_id provided.",
            },
            status=400,
        )

    client = db.clients.find_one(
        {"$or": [{"account_id": acc_id}, {"client_id": acc_id}]},
        {"_id": 0},
    ) or {}

    raw_alert = db.alerts.find_one({"account_id": acc_id}, {"_id": 0}) or {}
    alert = _normalize_alert(raw_alert)

    raw_transactions = fetch_transactions_by_id(acc_id, db=db)
    transactions = _normalize_transactions(raw_transactions)

    payload = {
        "account_id": acc_id,
        "client": client,
        "alert": alert,
        "transactions": transactions,
        "transaction_count": len(transactions),
    }

    if (
        request.headers.get("Accept", "").startswith("application/json")
        or request.GET.get("format") == "json"
    ):
        return JsonResponse(payload, safe=False)

    return render(request, "detail_account.html", payload)


# ==================================================
# 2. DASHBOARD
# ==================================================

def dashboard(request):
    if request.method == "POST":
        run_scoring()
        return redirect("dashboard")

    db = get_mongo_db()
    severity_filter = request.GET.get("severity")

    query = {"score_risque": {"$gt": MIN_SCORE}}
    if severity_filter in {"CRITIQUE", "MOYEN", "NORMAL"}:
        query["severity"] = severity_filter

    alerts = list(db.alerts.find(query, {"_id": 0}).sort("account_id", 1))
    for alert in alerts:
        _normalize_alert(alert)

    all_docs = list(db.alerts.find({}, {"_id": 0, "severity": 1}))
    counts = {
        "TOTAL": len(all_docs),
        "CRITIQUE": sum(1 for d in all_docs if d.get("severity") == "CRITIQUE"),
        "MOYEN": sum(1 for d in all_docs if d.get("severity") == "MOYEN"),
        "NORMAL": sum(1 for d in all_docs if d.get("severity") == "NORMAL"),
    }

    return render(
        request,
        "dashboard.html",
        {
            "alerts": alerts,
            "counts": counts,
            "severity_filter": severity_filter,
        },
    )


# ==================================================
# 3. EVALUATION
# ==================================================

def evaluation(request):
    metrics = evaluate()
    return render(request, "evaluation.html", {"metrics": metrics})


# ==================================================
# 4. AJOUTER UN CLIENT
# ==================================================

def add_client(request):
    if request.method != "POST":
        return render(request, "add_client.html")

    account_id = request.POST.get("account_id", "").strip()
    name = request.POST.get("name", "").strip()
    kyc_status = (
        request.POST.get("kyc_status")
        or request.POST.get("c_status")
        or "VERIFIED"
    ).strip()
    device_id = request.POST.get("device_id", "").strip()
    ip = request.POST.get("ip", "").strip()
    is_cgnat = request.POST.get("is_cgnat") == "on"

    try:
        baseline = float(request.POST.get("baseline_median_amount", "0"))
    except ValueError:
        return render(
            request,
            "add_client.html",
            {"error": "Le montant médian doit être un nombre."},
        )

    if not account_id or not name:
        return render(
            request,
            "add_client.html",
            {"error": "L'identifiant et le nom sont obligatoires."},
        )

    if baseline < 0:
        return render(
            request,
            "add_client.html",
            {"error": "Le montant ne peut pas être négatif."},
        )

    db = get_mongo_db()
    if db.clients.find_one({"account_id": account_id}):
        return render(
            request,
            "add_client.html",
            {"error": "Ce compte existe déjà."},
        )

    created_at = datetime.now(timezone.utc).isoformat()
    client_data = {
        "account_id": account_id,
        "name": name,
        "created_at": created_at,
        "kyc_status": kyc_status,
        "baseline_median_amount": baseline,
        "device_id": device_id or None,
        "ip": ip or None,
        "is_cgnat": is_cgnat,
    }

    result = db.clients.insert_one(client_data)
    driver = None

    try:
        driver = get_neo4j_driver()
        with driver.session() as session:
            def create_graph(tx):
                tx.run(
                    """
                    MERGE (c:Compte {id: $account_id})
                    SET c.created_at = $created_at,
                        c.kyc_status = $kyc_status
                    """,
                    account_id=account_id,
                    created_at=created_at,
                    kyc_status=kyc_status,
                )

                if device_id:
                    tx.run(
                        """
                        MATCH (c:Compte {id: $account_id})
                        MERGE (d:Appareil {device_id: $device_id})
                        MERGE (c)-[:CONNECTE_AVEC]->(d)
                        """,
                        account_id=account_id,
                        device_id=device_id,
                    )

                if ip:
                    tx.run(
                        """
                        MATCH (c:Compte {id: $account_id})
                        MERGE (i:IP {address: $ip})
                        SET i.is_cgnat = $is_cgnat
                        MERGE (c)-[:OBSERVE_SUR]->(i)
                        """,
                        account_id=account_id,
                        ip=ip,
                        is_cgnat=is_cgnat,
                    )

            session.execute_write(create_graph)
    except Exception as e:
        db.clients.delete_one({"_id": result.inserted_id})
        return render(
            request,
            "add_client.html",
            {"error": f"Erreur Neo4j : {e}"},
        )
    finally:
        if driver:
            driver.close()

    messages.success(request, f"Le client {account_id} a été ajouté avec succès.")
    return redirect("dashboard")


# ==================================================
# 5. MODIFIER UN CLIENT
# ==================================================

def update_client(request, account_id):
    db = get_mongo_db()
    client = db.clients.find_one({"account_id": account_id})

    if not client:
        messages.error(request, "Client introuvable.")
        return redirect("dashboard")

    if request.method == "POST":
        name = request.POST.get("name", "").strip()
        kyc_status = (
            request.POST.get("kyc_status")
            or request.POST.get("c_status")
            or client.get("kyc_status")
            or "VERIFIED"
        ).strip()
        device_id = request.POST.get("device_id", "").strip()
        ip = request.POST.get("ip", "").strip()
        is_cgnat = request.POST.get("is_cgnat") == "on"

        try:
            baseline = float(request.POST.get("baseline_median_amount", "0"))
        except (ValueError, TypeError):
            baseline = -1

        if not name or baseline < 0:
            return render(
                request,
                "update_client.html",
                {"client": client, "error": "Informations invalides."},
            )

        created_at = client.get("created_at")
        driver = None

        try:
            driver = get_neo4j_driver()
            with driver.session() as session:
                def update_graph(tx):
                    tx.run(
                        """
                        MERGE (c:Compte {id: $account_id})
                        SET c.kyc_status = $kyc_status
                        """,
                        account_id=account_id,
                        kyc_status=kyc_status,
                    )

                    tx.run(
                        """
                        MATCH (c:Compte {id: $account_id})
                        OPTIONAL MATCH (c)-[r:CONNECTE_AVEC]->()
                        WITH collect(r) AS relations
                        FOREACH (rel IN relations | DELETE rel)
                        """,
                        account_id=account_id,
                    )

                    tx.run(
                        """
                        MATCH (c:Compte {id: $account_id})
                        OPTIONAL MATCH (c)-[r:OBSERVE_SUR]->()
                        WITH collect(r) AS relations
                        FOREACH (rel IN relations | DELETE rel)
                        """,
                        account_id=account_id,
                    )

                    if device_id:
                        tx.run(
                            """
                            MATCH (c:Compte {id: $account_id})
                            MERGE (d:Appareil {device_id: $device_id})
                            MERGE (c)-[:CONNECTE_AVEC]->(d)
                            """,
                            account_id=account_id,
                            device_id=device_id,
                        )

                    if ip:
                        tx.run(
                            """
                            MATCH (c:Compte {id: $account_id})
                            MERGE (i:IP {address: $ip})
                            SET i.is_cgnat = $is_cgnat
                            MERGE (c)-[:OBSERVE_SUR]->(i)
                            """,
                            account_id=account_id,
                            ip=ip,
                            is_cgnat=is_cgnat,
                        )

                session.execute_write(update_graph)

            update_fields = {
                "name": name,
                "kyc_status": kyc_status,
                "baseline_median_amount": baseline,
                "device_id": device_id or None,
                "ip": ip or None,
                "is_cgnat": is_cgnat,
            }
            if created_at:
                update_fields["created_at"] = created_at

            db.clients.update_one(
                {"account_id": account_id},
                {
                    "$set": update_fields,
                    "$unset": {"c_status": "", "devices": ""},
                },
            )

            messages.success(request, "Client modifié avec succès.")
            return redirect("dashboard")
        except Exception as e:
            messages.error(request, f"Erreur pendant la modification : {e}")
        finally:
            if driver:
                driver.close()

    return render(request, "update_client.html", {"client": client})


# ==================================================
# 6. SUPPRIMER UN CLIENT
# ==================================================

def delete_client(request, account_id):
    if request.method != "POST":
        return redirect("dashboard")

    db = get_mongo_db()
    client = db.clients.find_one({"account_id": account_id})

    if not client:
        messages.error(request, "Client introuvable.")
        return redirect("dashboard")

    driver = None
    try:
        driver = get_neo4j_driver()
        with driver.session() as session:
            session.run(
                """
                MATCH (c:Compte)
                WHERE c.id = $account_id
                   OR c.account_id = $account_id
                DETACH DELETE c
                """,
                account_id=account_id,
            )

        db.transactions.delete_many(
            {"$or": [{"from_account": account_id}, {"to_account": account_id}]}
        )
        db.alerts.delete_many({"account_id": account_id})
        db.clients.delete_one({"account_id": account_id})

        messages.success(request, f"Le compte {account_id} a été supprimé.")
    except Exception as e:
        messages.error(request, f"Erreur pendant la suppression : {e}")
    finally:
        if driver:
            driver.close()

    return redirect("dashboard")


# ==================================================
# 7. LOGIN
# ==================================================

def Login(request):
    if request.method == "POST":
        account_id = request.POST.get("account_id", "").strip()
        name = request.POST.get("name", "").strip()
        db = get_mongo_db()
        client = db.clients.find_one({"account_id": account_id})

        if client:
            clients = list(
                db.clients.find(
                    {"account_id": {"$ne": account_id}},
                    {"_id": 0, "account_id": 1, "name": 1},
                )
                .sort("account_id", 1)
                .limit(100)
            )
            request.session["account_id"] = account_id
            request.session["name"] = name or client.get("name", "")
            return render(
                request,
                "made_transactions.html",
                {
                    "name": request.session["name"],
                    "account_id": account_id,
                    "All": clients,
                },
            )

        return render(request, "Login.html", {"error": "Identifiants incorrects."})

    return render(request, "Login.html")


# ==================================================
# 8. EFFECTUER UNE TRANSACTION
# ==================================================

def transaction_made(request):
    from_account = request.session.get("account_id")
    if not from_account:
        return redirect("Login")

    db = get_mongo_db()
    error = None

    if request.method == "POST":
        to_account = request.POST.get("to_account", "").strip()
        try:
            amount = round(float(request.POST.get("amount", "")), 2)
        except (ValueError, TypeError):
            amount = 0

        if not to_account or to_account == from_account:
            error = "Destinataire invalide."
        elif amount <= 0:
            error = "Montant invalide."
        elif not db.clients.find_one({"account_id": to_account}):
            error = "Compte destinataire introuvable."
        else:
            forwarded_ip = request.META.get("HTTP_X_FORWARDED_FOR")
            if forwarded_ip:
                ip = forwarded_ip.split(",")[0].strip()
            else:
                ip = request.META.get("REMOTE_ADDR", "0.0.0.0")

            parts = ip.split(".")
            is_cgnat = False
            try:
                is_cgnat = (
                    len(parts) == 4
                    and parts[0] == "100"
                    and 64 <= int(parts[1]) <= 127
                )
            except ValueError:
                is_cgnat = False

            sender = db.clients.find_one({"account_id": from_account}) or {}
            devices = sender.get("devices") or []
            device_id = sender.get("device_id") or (devices[0] if devices else "DEV_WEB")
            timestamp = datetime.now(timezone.utc).isoformat()
            tx_id = f"TX_{uuid4().hex[:8].upper()}"

            transaction_data = {
                "tx_id": tx_id,
                "from_account": from_account,
                "to_account": to_account,
                "amount": amount,
                "timestamp": timestamp,
                "device_id": device_id,
                "ip": ip,
                "is_cgnat": is_cgnat,
            }

            db.transactions.insert_one(transaction_data)
            driver = None

            try:
                driver = get_neo4j_driver()
                with driver.session() as session:
                    def create_transaction(tx):
                        tx.run(
                            """
                            MERGE (sender:Compte {id: $from_account})
                            MERGE (receiver:Compte {id: $to_account})
                            CREATE (sender)-[:TRANSFERE {
                                tx_id: $tx_id,
                                amount: $amount,
                                timestamp: $timestamp
                            }]->(receiver)
                            """,
                            from_account=from_account,
                            to_account=to_account,
                            tx_id=tx_id,
                            amount=amount,
                            timestamp=timestamp,
                        )

                        if device_id:
                            tx.run(
                                """
                                MATCH (sender:Compte {id: $from_account})
                                MERGE (d:Appareil {device_id: $device_id})
                                MERGE (sender)-[:CONNECTE_AVEC]->(d)
                                """,
                                from_account=from_account,
                                device_id=device_id,
                            )

                        if ip:
                            tx.run(
                                """
                                MATCH (sender:Compte {id: $from_account})
                                MERGE (i:IP {address: $ip})
                                SET i.is_cgnat = $is_cgnat
                                MERGE (sender)-[:OBSERVE_SUR]->(i)
                                """,
                                from_account=from_account,
                                ip=ip,
                                is_cgnat=is_cgnat,
                            )

                    session.execute_write(create_transaction)
            except Exception as e:
                db.transactions.delete_one({"tx_id": tx_id})
                error = f"Erreur Neo4j, transaction annulée : {e}"
            else:
                messages.success(request, f"Transfert de {amount:.2f} envoyé ({tx_id}).")
                return redirect("transaction_made")
            finally:
                if driver:
                    driver.close()

    clients = list(
        db.clients.find(
            {"account_id": {"$ne": from_account}},
            {"_id": 0, "account_id": 1, "name": 1},
        )
        .sort("account_id", 1)
        .limit(100)
    )

    return render(
        request,
        "made_transactions.html",
        {
            "name": request.session.get("name"),
            "account_id": from_account,
            "All": clients,
            "error": error,
        },
    )
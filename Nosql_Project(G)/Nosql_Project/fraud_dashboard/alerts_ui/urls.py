
from django.urls import path
from . import views

urlpatterns = [
    # Dashboard
    path("", views.dashboard, name="dashboard"),

    # Détails d'un compte
    path(
        "detail_acc/<str:account_id>/",
        views.detail_acc,
        name="detail_acc"
    ),

    path(
        "detail_acc/",
        views.detail_acc,
        name="detail_acc_query"
    ),

    # Évaluation
    path("evaluation/", views.evaluation, name="evaluation"),

    # Gestion des clients
    path("add-client/", views.add_client, name="add_client"),

    path(
        "clients/<str:account_id>/modifier/",
        views.update_client,
        name="update_client"
    ),

    path(
        "clients/<str:account_id>/supprimer/",
        views.delete_client,
        name="delete_client"
    ),

    # Connexion
    path("Log-in/", views.Login, name="Login"),

    # Transactions
    path(
        "transaction_made/",
        views.transaction_made,
        name="transaction_made"
    ),
]

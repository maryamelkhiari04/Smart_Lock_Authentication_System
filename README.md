# Smart_Lock_Authentication_System (AegisLock IoT)

Système de contrôle d'accès IoT par **double authentification biométrique 2FA (Reconnaissance Faciale + Reconnaissance Vocale)** avec **panneau d'administration web** et base de données **SQLite**.

## Interface d'administration

L'interface web est dédiée exclusivement à l'**Administrateur** (protégée par mot de passe) :
- **Identifiants par défaut** : `admin` / `Admin@2026!` (configurables via `SMARTLOCK_ADMIN_USER` et `SMARTLOCK_ADMIN_PASS`).
- **Profils Utilisateurs** : liste des profils enregistrés et fiche détaillée complète (métadonnées, empreintes faciales & vocales chiffrées, statistiques, historique, suspension/suppression).
- **Ajouter un Utilisateur** : enrôlement biométrique complet (captures faciales caméra/image + empreintes vocales micro/WAV) ou chargement de profils de démonstration.
- **Journal d'Audit & IoT** : historique en temps réel des tentatives d'accès et événements de sécurité.

## Palette de couleurs (Emerald Green Palette)

- **Navy Blue** `#081C2D`
- **Emerald Green** `#1F7A63`
- **Soft White** `#F5F7FA`
- **Cool Gray** `#9AA3A8`

## Base de données SQLite

Le projet utilise **SQLite** nativement via `sqlite3` (aucune installation de serveur DB externe requise) :
- Fichier généré automatiquement au démarrage : `data/smartlock.db` (modifiable via `SMARTLOCK_DB_PATH`).
- Clé de chiffrement des templates générée dans `data/.master.key`.
- Tables créées automatiquement dans `backend/storage/database.py` : `users`, `biometric_templates`, `admins`, `admin_sessions`, `access_logs`, `system_settings`.

## Lancement rapide

```powershell
# Démarrer le serveur FastAPI + Interface Admin
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Ouvrez ensuite `http://127.0.0.1:8000` dans votre navigateur.

## Tests automatisés

```powershell
python -m unittest discover -s tests -v
```

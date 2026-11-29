# GamingHub — comptes et connexion OpenXBL

## Ce qui a été ajouté
- Inscription et connexion par pseudo/e-mail + mot de passe.
- Champ facultatif pour la clé API OpenXBL pendant l'inscription.
- Guide intégré pour créer/récupérer une clé OpenXBL.
- Vérification de la clé auprès d'OpenXBL avant de l'accepter.
- Clés OpenXBL chiffrées côté serveur avec Fernet.
- Données de chaque compte isolées dans PostgreSQL.
- Gestion de la clé dans « Compte / clé Xbox » et déconnexion.

**Important :** ne saisis jamais ton mot de passe Microsoft/Xbox dans GamingHub. Le champ accepte uniquement une clé API OpenXBL.

## Configuration nécessaire
Il faut une base PostgreSQL persistante (par exemple Neon ou Supabase) et trois variables d'environnement :
- `DATABASE_URL` : URL PostgreSQL fournie par le service de base de données.
- `APP_SECRET_KEY` : secret long et aléatoire pour les sessions.
- `ENCRYPTION_KEY` : clé Fernet utilisée pour chiffrer les clés OpenXBL.

Générer les deux secrets avec Python :

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Garde `APP_SECRET_KEY` et `ENCRYPTION_KEY` privées. Ne les mets jamais dans GitHub. Si tu perds `ENCRYPTION_KEY`, les clés OpenXBL déjà enregistrées ne pourront plus être déchiffrées.

## Lancer en local
1. Installe Python 3.11+.
2. `pip install -r requirements.txt`
3. Configure les trois variables d'environnement ci-dessus (ou crée un `.env` local à partir de `.env.example` et charge-le avec ton outil habituel).
4. `python app.py`
5. Ouvre `http://127.0.0.1:5000` et crée ton compte.

## Déploiement Vercel
1. Crée une base PostgreSQL persistante et récupère son URL.
2. Importe le dossier du projet dans GitHub.
3. Dans Vercel > Project > Settings > Environment Variables, ajoute les trois variables.
4. Déploie le projet.
5. Ouvre le domaine Vercel et crée ton compte.

Vercel exécute l'application dans un environnement serverless : le moniteur réseau local et l'allumage de la Xbox ne peuvent pas fonctionner depuis le cloud Vercel, car celui-ci n'est pas sur ton Wi-Fi. Pour ces fonctions, il faudra garder un petit relais local sur un appareil de ton réseau.

## À savoir
- La clé OpenXBL est facultative à l'inscription et peut être ajoutée plus tard depuis « Compte / clé Xbox ».
- Les données du tableau de bord sont enregistrées par compte dans PostgreSQL.
- Les anciennes données locales présentes dans `data.json` ne sont pas importées automatiquement.

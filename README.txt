OkazGo — version Mac PRO (sécurisée, simple)

Démarrage :
  npm install
  npm start
Puis ouvrez http://localhost:3000

Sécurité incluse :
- Helmet + CSP, Referrer-Policy stricte
- Rate limiting global + écritures
- HPP (HTTP Parameter Pollution)
- CSRF double cookie (token transmis au formulaire)
- Sanitization champs texte + EJS échappe par défaut
- Uploads images : JPEG/PNG/WebP, 6 Mo, vérification signature binaire
- Honeypot anti-bot dans les formulaires

Logo : public/img/logo.svg

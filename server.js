// =================================================================
//                      IMPORTS ET CONFIGURATION
// =================================================================
require('dotenv').config(); // Charge les variables d'environnement depuis le fichier .env
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;

const app = express();

// Middleware (Intergiciels)
app.use(cors()); // Autorise les requêtes depuis votre application Angular
app.use(express.json()); // Analyse les requêtes JSON entrantes
app.use(passport.initialize()); // Initialise Passport pour l'authentification

// =================================================================
//                      "BASE DE DONNÉES" EN MÉMOIRE
// =================================================================
// Dans une vraie application, vous utiliseriez une base de données appropriée comme PostgreSQL ou MongoDB.
// Pour cette démo, nous stockerons les utilisateurs et les jetons de rafraîchissement en mémoire.
const users = [
  {
    id: 1,
    email: 'student@angular.com',
    password: 'password123', // Dans une vraie application, ce serait un mot de passe haché
    name: 'Étudiant Angular',
  },
];

// Stocke les jetons de rafraîchissement actifs. À la déconnexion, nous les supprimerons d'ici.
let activeRefreshTokens = [];

// =================================================================
//                      CONFIGURATION DE PASSPORT (pour Google OAuth)
// =================================================================
passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: process.env.GOOGLE_CALLBACK_URL,
    },
    // Cette fonction est appelée lorsque Google authentifie l'utilisateur avec succès.
    (accessToken, refreshToken, profile, done) => {
      // Ici, vous devriez normalement trouver ou créer un utilisateur dans votre base de données.
      // Pour cette démo, nous utiliserons simplement les informations de profil de Google.
      console.log('Profil Google :', profile);

      const user = {
        id: profile.id,
        email: profile.emails[0].value,
        name: profile.displayName,
        provider: 'google',
      };
      
      // L'objet 'user' est ensuite passé à la route de rappel (callback).
      return done(null, user);
    }
  )
);

// =================================================================
//                      FONCTIONS UTILITAIRES
// =================================================================
/**
 * Génère un jeton d'accès.
 * @param {object} user - L'objet utilisateur à inclure dans le payload du jeton.
 * @returns {string} Le jeton d'accès JWT généré.
 */
function generateAccessToken(user) {
  return jwt.sign({ id: user.id, name: user.name }, process.env.JWT_ACCESS_SECRET, {
    expiresIn: '15m', // Courte durée pour la sécurité
  });
}

/**
 * Génère un jeton de rafraîchissement.
 * @param {object} user - L'objet utilisateur à inclure dans le payload du jeton.
 * @returns {string} Le jeton de rafraîchissement JWT généré.
 */
function generateRefreshToken(user) {
    return jwt.sign({ id: user.id, name: user.name }, process.env.JWT_REFRESH_SECRET, {
        expiresIn: '7d', // Longue durée
    });
}


// =================================================================
//                      ROUTES D'AUTHENTIFICATION
// =================================================================

// MODULE 2 : AUTHENTIFICATION JWT LOCALE
app.post('/auth/login', (req, res) => {
  const { email, password } = req.body;

  // Recherche l'utilisateur dans notre "base de données"
  const user = users.find((u) => u.email === email && u.password === password);

  if (!user) {
    return res.status(401).json({ message: 'Identifiants invalides' });
  }

  // Si les identifiants sont valides, générer les jetons
  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);

  // Stocke le jeton de rafraîchissement pour savoir qu'il est actif
  activeRefreshTokens.push(refreshToken);

  res.json({
    accessToken,
    refreshToken,
  });
});

// MODULE 4 : RAFRAÎCHISSEMENT DU JETON
app.post('/auth/refresh-token', (req, res) => {
    const { refreshToken } = req.body;
  
    if (!refreshToken) {
      return res.status(401).json({ message: 'Le jeton de rafraîchissement est requis' });
    }
  
    // Vérifie si le jeton de rafraîchissement est dans notre liste de jetons actifs
    if (!activeRefreshTokens.includes(refreshToken)) {
      return res.status(403).json({ message: 'Le jeton de rafraîchissement n\'est pas valide ou a été révoqué' });
    }
  
    // Vérifie le jeton de rafraîchissement
    jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET, (err, user) => {
      if (err) {
        return res.status(403).json({ message: 'Jeton de rafraîchissement invalide' });
      }
  
      // S'il est valide, générer un nouveau jeton d'accès
      const newAccessToken = generateAccessToken({ id: user.id, name: user.name });
      res.json({ accessToken: newAccessToken });
    });
});

// DÉCONNEXION
app.post('/auth/logout', (req, res) => {
    const { refreshToken } = req.body;
    // Supprime le jeton de rafraîchissement de notre liste active
    activeRefreshTokens = activeRefreshTokens.filter(token => token !== refreshToken);
    res.status(200).json({ message: 'Déconnexion réussie' });
});


// MODULE 3 : GOOGLE OAUTH 2.0
// Étape 1 : Redirige l'utilisateur vers l'écran de consentement de Google
app.get(
  '/auth/google',
  passport.authenticate('google', {
    scope: ['profile', 'email'], // Les permissions que nous demandons à l'utilisateur
    session: false, // Nous utilisons des JWT, pas des sessions
  })
);

// Étape 2 : Google redirige vers cette URL après le consentement de l'utilisateur
app.get(
  '/auth/google/callback',
  passport.authenticate('google', { failureRedirect: '/login', session: false }),
  (req, res) => {
    // `req.user` est rempli par la fonction de rappel de Passport
    const user = req.user;

    // Génère nos propres JWT pour l'utilisateur
    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    // Stocke le jeton de rafraîchissement
    activeRefreshTokens.push(refreshToken);

    // Redirige l'utilisateur vers l'application Angular avec les jetons dans l'URL
    // L'application Angular les lira depuis l'URL et les stockera.
    res.redirect(
      `${process.env.CLIENT_ORIGIN_URL}/auth/callback?accessToken=${accessToken}&refreshToken=${refreshToken}`
    );
  }
);


// =================================================================
//                      ROUTE API PROTÉGÉE
// =================================================================
// Ceci est une fonction middleware pour protéger les routes
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Jeton de type Bearer
  
    if (token == null) {
      return res.sendStatus(401); // Non autorisé
    }
  
    jwt.verify(token, process.env.JWT_ACCESS_SECRET, (err, user) => {
      if (err) {
        return res.sendStatus(403); // Interdit (le jeton n'est plus valide)
      }
      req.user = user;
      next();
    });
}
  
// Un exemple de route protégée
app.get('/api/profile', authenticateToken, (req, res) => {
    // req.user est disponible ici grâce au middleware authenticateToken
    res.json({ 
        message: `Bienvenue, ${req.user.name} ! Ceci est un contenu protégé.`,
        user: req.user 
    });
});


// =================================================================
//                      DÉMARRAGE DU SERVEUR
// =================================================================
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 Serveur d'authentification à l'écoute sur le port ${PORT}`);
});

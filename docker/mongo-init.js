// Runs once, on the first start with an empty data volume (mongo image: /docker-entrypoint-initdb.d).
// Least privilege: the app gets readWrite on its own database only, never the root account.
db.getSiblingDB('oauth-auth-lab').createUser({
  user: 'app',
  pwd: process.env.MONGO_APP_PASSWORD,
  roles: [{ role: 'readWrite', db: 'oauth-auth-lab' }],
});

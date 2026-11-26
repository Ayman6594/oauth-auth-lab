// Fixed messages only: never echo query-string content into the page (reflected XSS).
const ERRORS = {
  login: 'Invalid email or password.',
  register: 'Registration failed. Use a valid email and a password of 15+ characters, or log in if you already have an account.',
  oauth: 'Sign-in with the provider failed. If an account already uses this email, log in with it and link the provider from your profile.',
};
const $ = (id) => document.getElementById(id);
$('error').textContent = ERRORS[new URLSearchParams(location.search).get('error')] ?? '';

const [profileRes, providers] = await Promise.all([fetch('/profile'), fetch('/providers').then((r) => r.json())]);
const signedIn = profileRes.ok;
if (signedIn) $('profile').textContent = JSON.stringify(await profileRes.json(), null, 2);
$('signed-in').hidden = !signedIn;
$('signed-out').hidden = signedIn;
$('oauth-title').textContent = signedIn ? 'Link another provider' : 'Or continue with';
$('google').hidden = !providers.google;
$('github').hidden = !providers.github;
$('oauth').hidden = !providers.google && !providers.github;

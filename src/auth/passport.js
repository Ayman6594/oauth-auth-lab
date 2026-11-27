import passport from 'passport';
import { Strategy as LocalStrategy } from 'passport-local';
import { Strategy as GitHubStrategy } from 'passport-github2';
import * as oidc from 'openid-client';
import { Strategy as OidcStrategy } from 'openid-client/passport';
import { config } from '../config.js';
import { logger } from '../logger.js';
import { User } from '../models/User.js';
import { verifyPassword, DUMMY_HASH } from './password.js';

// Only the user ID goes in the session; the user is re-loaded from MongoDB on each request.
passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser(async (id, done) => {
  try {
    done(null, (await User.findById(id)) ?? false);
  } catch (err) {
    done(err);
  }
});

passport.use(
  new LocalStrategy({ usernameField: 'email' }, async (email, password, done) => {
    try {
      const user = await User.findOne({ email: String(email).trim().toLowerCase() }).select('+passwordHash');
      // Always run one argon2 verification, even for unknown or OAuth-only users (no timing-based user enumeration).
      const ok = await verifyPassword(user?.passwordHash ?? DUMMY_HASH, String(password));
      done(null, ok && user?.passwordHash ? user : false);
    } catch (err) {
      done(err);
    }
  }),
);

/**
 * Account resolution for OAuth logins.
 * - Logged in already  -> LINK this provider to the current user (they proved control of both accounts).
 * - Known identity     -> log in.
 * - New identity whose email already exists -> REFUSE. Auto-linking by email lets an attacker who
 *   pre-registered victim@x.com take over the victim's account (pre-account hijacking).
 * - Otherwise          -> create a user.
 * Returns [user | false, info]: info.message on refusal, info.linked only when an identity was really added.
 */
export async function resolveOAuthUser(currentUser, provider, providerId, email, displayName) {
  const owner = await User.findOne({ providers: { $elemMatch: { provider, providerId } } });
  if (currentUser) {
    if (owner && !owner._id.equals(currentUser._id)) return [false, { message: 'identity_linked_elsewhere' }];
    if (owner) return [currentUser]; // already linked: a plain re-login
    currentUser.providers.push({ provider, providerId });
    await currentUser.save();
    return [currentUser, { linked: true }];
  }
  if (owner) return [owner];
  if (email && (await User.exists({ email }))) return [false, { message: 'email_in_use' }];
  return [await User.create({ email, displayName, providers: [{ provider, providerId }] })];
}

const finish = (done) => ([user, info]) => done(null, user, info);

// openid-client sends only PKCE when the provider supports it; we also add state + nonce (defense in depth).
// Its callback handler verifies both because they are stored with the PKCE verifier in the session.
class GoogleStrategy extends OidcStrategy {
  authorizationRequestParams(req, options) {
    const params = super.authorizationRequestParams(req, options);
    params.set('state', oidc.randomState());
    params.set('nonce', oidc.randomNonce());
    return params;
  }
}

export async function configurePassport() {
  let oidcConfig;
  if (config.google) {
    // Discovery fetches Google's endpoints + signing keys (JWKS) from /.well-known/openid-configuration.
    // If Google is unreachable, run without it instead of taking local/GitHub login down too.
    // shortcut: Google stays off until the next restart; add a background retry if this happens in production.
    try {
      oidcConfig = await oidc.discovery(new URL('https://accounts.google.com'), config.google.clientId, config.google.clientSecret);
    } catch (err) {
      logger.error({ err }, 'google oidc discovery failed: google login disabled');
      config.google = null;
    }
  }
  if (config.google) {
    passport.use(
      'google',
      new GoogleStrategy(
        { config: oidcConfig, scope: 'openid email profile', callbackURL: config.google.callbackURL, passReqToCallback: true },
        // By the time we get here the ID token signature, iss, aud, exp, state and nonce are already verified.
        (req, tokens, done) => {
          const c = tokens.claims();
          resolveOAuthUser(req.user, 'google', c.sub, c.email_verified ? c.email : undefined, c.name)
            .then(finish(done), done);
        },
      ),
    );
  }

  if (config.github) {
    passport.use(
      new GitHubStrategy(
        {
          clientID: config.github.clientId,
          clientSecret: config.github.clientSecret,
          callbackURL: config.github.callbackURL,
          scope: ['read:user', 'user:email'],
          state: true,
          pkce: true,
          allRawEmails: true, // the default mode drops the `verified` flag
          passReqToCallback: true,
        },
        // Provider tokens are deliberately not stored: we only need them once, to read the profile.
        (req, _accessToken, _refreshToken, profile, done) => {
          const email = profile.emails?.find((e) => e.primary && e.verified)?.value;
          resolveOAuthUser(req.user, 'github', String(profile.id), email, profile.displayName || profile.username)
            .then(finish(done), done);
        },
      ),
    );
  }
}

export { passport };

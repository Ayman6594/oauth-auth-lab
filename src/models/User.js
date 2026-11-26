import mongoose from 'mongoose';

const identitySchema = new mongoose.Schema(
  {
    provider: { type: String, enum: ['google', 'github'], required: true },
    providerId: { type: String, required: true }, // Google `sub` / GitHub numeric user id: stable, unlike email
  },
  { _id: false },
);

const userSchema = new mongoose.Schema(
  {
    email: { type: String, lowercase: true, trim: true }, // only stored when verified (or self-registered)
    displayName: String,
    passwordHash: { type: String, select: false }, // never loaded unless explicitly asked for
    providers: [identitySchema],
  },
  { timestamps: true },
);

// Partial indexes: OAuth users may have no email, local users have no providers.
userSchema.index({ email: 1 }, { unique: true, partialFilterExpression: { email: { $type: 'string' } } });
userSchema.index(
  { 'providers.provider': 1, 'providers.providerId': 1 },
  { unique: true, partialFilterExpression: { 'providers.providerId': { $type: 'string' } } },
);

export const User = mongoose.model('User', userSchema);

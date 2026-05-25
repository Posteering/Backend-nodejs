import jwt, { SignOptions, VerifyOptions, JwtPayload } from "jsonwebtoken";
import crypto from "crypto";




export interface TokenPayload extends JwtPayload {
  userId: string;
  email: string;
  roles: string[];
}


export interface AuthTokens {
  accessToken: string;
  refreshToken: string;
  expiresIn: number; // seconds
}

export interface TokenVerificationResult {
  valid: boolean;
  payload?: TokenPayload;
  error?: string;
}



const ACCESS_TOKEN_SECRET = process.env.ACCESS_TOKEN_SECRET ?? crypto.randomBytes(64).toString("hex");

const REFRESH_TOKEN_SECRET = process.env.REFRESH_TOKEN_SECRET ?? crypto.randomBytes(64).toString("hex");

const ACCESS_TOKEN_EXPIRY = "30m";  
const REFRESH_TOKEN_EXPIRY = "7d";  
const ACCESS_TOKEN_EXPIRY_SECONDS = 15 * 60;

// ─── In-memory refresh token store (replace with Redis/DB in production) ──────

const refreshTokenStore = new Set<string>();

// ─── Token Generation ─────────────────────────────────────────────────────────





export function signAccessToken(payload: Omit<TokenPayload, keyof JwtPayload>): string {
  const options: SignOptions = {
    expiresIn: ACCESS_TOKEN_EXPIRY,
    algorithm: "HS256",
    issuer: "posteering",
    audience: "posteering-client",
  };

  return jwt.sign(payload, ACCESS_TOKEN_SECRET, options);

}

export function signRefreshToken(userId: string): string {
  const options: SignOptions = {
    expiresIn: REFRESH_TOKEN_EXPIRY,
    algorithm: "HS256",
    issuer: "myapp",
    jwtid: crypto.randomUUID(), // unique token ID — allows targeted revocation
  };



  const token = jwt.sign({ userId }, REFRESH_TOKEN_SECRET, options);
  refreshTokenStore.add(token); // persist in store
  return token;
}

/**
 * Issues a full auth token pair for a user.
 */
export function issueTokens(userId: string,email: string,roles: string[] = ["user"]): AuthTokens {
  const accessToken = signAccessToken({ userId, email, roles });
  const refreshToken = signRefreshToken(userId);

  return {
    accessToken,
    refreshToken,
    expiresIn: ACCESS_TOKEN_EXPIRY_SECONDS,
  };
}



export function verifyAccessToken(token: string): TokenVerificationResult {
  try {
    const options: VerifyOptions = {
      algorithms: ["HS256"],
      issuer: "posteering",
      audience: "posteering-client",
    };

    const payload = jwt.verify(token, ACCESS_TOKEN_SECRET, options) as TokenPayload;
    return { valid: true, payload };
  } catch (err) {
    return { valid: false, error: (err as Error).message };
  }
}





export function verifyRefreshToken(token: string): { valid: boolean; userId?: string; error?: string } {
  // Check the token is still in our store (not revoked)
  if (!refreshTokenStore.has(token)) {
    return { valid: false, error: "Refresh token has been revoked or is unknown." };
  }

  try {
    const options: VerifyOptions = {
      algorithms: ["HS256"],
      issuer: "posteering",
    };

    const payload = jwt.verify(token, REFRESH_TOKEN_SECRET, options) as JwtPayload & {
      userId: string;
    };

    return { valid: true, userId: payload.userId };
  } catch (err) {
    return { valid: false, error: (err as Error).message };
  }
}

// ─── Token Rotation ───────────────────────────────────────────────────────────


export function rotateTokens(refreshToken: string,email: string,roles: string[] = ["user"]): AuthTokens | null {
  const { valid, userId, error } = verifyRefreshToken(refreshToken);

  if (!valid || !userId) {
    console.warn("Token rotation failed:", error);
    return null;
  }

  
  revokeRefreshToken(refreshToken);

  // Issue a fresh pair
  return issueTokens(userId, email, roles);
}



export function revokeRefreshToken(token: string): boolean {
  return refreshTokenStore.delete(token);
}

/**
 * Revokes all refresh tokens for a user (e.g. password change, account lock).
 */
export function revokeAllUserTokens(userId: string): number {
  let count = 0;

  for (const token of refreshTokenStore) {
    try {
      const payload = jwt.decode(token) as JwtPayload & { userId?: string };
      if (payload?.userId === userId) {
        refreshTokenStore.delete(token);
        count++;
      }
    } catch {
      refreshTokenStore.delete(token);
    }
  }

  return count;
}

// ─── Middleware Helper ────────────────────────────────────────────────────────

/**
 * Usage (Express):
 *   const token = extractBearerToken(req.headers.authorization);
 *   if (!token) return res.status(401).json({ error: "Missing token" });
 *   const { valid, payload } = verifyAccessToken(token);
 */



export function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader?.startsWith("Bearer ")) return null;
  const token = authHeader.slice(7).trim();
  return token.length > 0 ? token : null;
}

// ─── Quick-start Example ──────────────────────────────────────────────────────
//
//  // 1. Login — issue tokens
//  const tokens = issueTokens("user-123", "alice@example.com", ["user", "admin"]);
//
//  // 2. Verify on each protected request
//  const { valid, payload } = verifyAccessToken(tokens.accessToken);
//  if (!valid) throw new Error("Unauthorized");
//
//  // 3. Refresh when the access token expires
//  const newTokens = rotateTokens(tokens.refreshToken, payload!.email, payload!.roles);
//
//  // 4. Logout — revoke the refresh token
//  revokeRefreshToken(tokens.refreshToken)


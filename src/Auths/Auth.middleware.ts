import { Request, Response, NextFunction } from "express";
import {extractBearerToken,verifyAccessToken,TokenPayload,} from "../Auths/Auth";

// Augment Express Request with the decoded JWT payload
declare global {
  namespace Express {
    interface Request {
      user?: TokenPayload;
    }
  }
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req.headers.authorization);

  if (!token) {
    res.status(401).json({ error: "Authorization header missing or malformed." });
    return;
  }

  const { valid, payload, error } = verifyAccessToken(token);

  if (!valid || !payload) {
    res.status(401).json({ error: error ?? "Invalid or expired token." });
    return;
  }

  req.user = payload;
  next();
}

 
export function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const userRoles = req.user?.roles ?? [];
    const hasRole = roles.some((r) => userRoles.includes(r));

    if (!hasRole) {
      res.status(403).json({
        error: `Access denied. Required role(s): ${roles.join(", ")}.`,
      });
      return;
    }

    next();
  };
}





/**
 * requireRole — gates a route to users who have at least one of the given roles.
 * Must be used after requireAuth.
 *
 * Usage:
 *   router.delete("/admin/user/:id", requireAuth, requireRole("admin"), handler); **/
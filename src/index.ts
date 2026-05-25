import {issueTokens,rotateTokens,revokeRefreshToken} from "./Auths/Auth";
import * as functions from "firebase-functions";
import {setGlobalOptions} from "firebase-functions";
import * as logger from "firebase-functions/logger";
import {dbConnect,auth}  from "./Connection";


// For cost control, you can set the maximum number of containers that can be
// running at the same time. This helps mitigate the impact of unexpected
// traffic spikes by instead downgrading performance. This limit is a
// per-function limit. You can override the limit for each function using the
// `maxInstances` option in the function's options, e.g.
// `onRequest({ maxInstances: 5 }, (req, res) => { ... })`.
// NOTE: setGlobalOptions does not apply to functions using the v1 API. V1
// functions should each use functions.runWith({ maxInstances: 10 }) instead.
// In the v1 API, each function can only serve one request per container, so
// this will be the maximum concurrent request count.
setGlobalOptions({ maxInstances: 10 });


// ─── POST /auth/login ────────────────────────────────────────────
export const login = functions.https.onRequest(async (req, res) => {
  
    if (req.method !== "POST") {
      res.status(405).json({ error: "Method not allowed." });
        return;
    }
  
    const { email, password } = req.body as { email?: string; password?: string };
    logger.info(`Login ${email} ${password}`, {structuredData: true});
    if (!email || !password) {
      res.status(400).json({ error: "email and password are required." });
      return;
    }
 
 
    try {
        // Look up the user in Firebase Auth
        const userRecord = await auth.getUserByEmail(email);
        // Fetch roles from Firestore (or custom claims)
        const profileDoc = await dbConnect.collection("users").doc(userRecord.uid).get();
        const roles: string[] = profileDoc.data()?.roles ?? ["user"];
    
        const tokens = issueTokens(userRecord.uid, email, roles);
        res.status(200).json(tokens);
    
      } catch (err) {
       functions.logger.error("Login error", err);
         res.json(err);
     }
});



// ─── POST /auth/refreah ────────────────────────────────────────────
export const refresh = functions.https.onRequest(async (req, res) => {

    if (req.method !== "POST") {
     res.status(405).json({ error: "Method not allowed." });
    return;
  }

  const { refreshToken, email, roles } = req.body as {
    refreshToken?: string;
    email?: string;
    roles?: string[];
  };

  if (!refreshToken || !email) {
    res.status(400).json({ error: "refreshToken and email are required." });
    return;
  }

  const newTokens = rotateTokens(refreshToken, email, roles);

  if (!newTokens) {
    res.status(401).json({ error: "Refresh token invalid or expired." });
    return;
  }

  res.json(newTokens);
});



// ─── POST /auth/logout ────────────────────────────────────────────
export const logout = functions.https.onRequest(async (req, res) => {

  if (req.method !== "POST") {
     res.status(405).json({ error: "Method not allowed." });
    return;
  }

  const { refreshToken } = req.body as { refreshToken?: string };

  if (refreshToken) {
    revokeRefreshToken(refreshToken);
  }

  res.json({ message: "Logged out successfully." });
});




// ─── POST /auth/registration ────────────────────────────────────────────
export const registeruser = functions.https.onRequest(async (req, res) => {
  if (req.method !== "POST") {
     res.status(405).json({ error: "Method not allowed." });
    return;
  }
    try{

        const userRecord = await auth.createUser({
          email: req.body.user.email,
          password: req.body.user.password,
          displayName: req.body.user.fullname,
          emailVerified: true
        });
        let doc = dbConnect.collection("users").doc(userRecord.uid);
        await doc.set({ user: req.body.user })
        res.json("Resgistered user.");
        
    }catch(e){
         res.json(e);
    }
  
});




// ─── POST /auth/logout-all ─────────────────────────────────────────────────────
// Revokes every refresh token for the authenticated user (e.g. after password change).
// const loginOuts = functions.https.onRequest(async (req, res) => {
//   const userId = req.user!.userId;
//   const count = revokeAllUserTokens(userId);
//   res.json({ message: `Revoked ${count} session(s).` });
// });



// ─── GET /auth/me ─────────────────────────────────────────────────────────────
// const me = functions.https.onRequest(async (req, res) => {
//   res.json({ user: req.user });
// });

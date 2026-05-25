var admin = require("firebase-admin");

var serviceAccount = require("../../posteering-225cc-firebase-adminsdk-fbsvc-699a2a20df.json");

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});


export const dbConnect = admin.firestore();
export const auth = admin.auth();



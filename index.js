import "dotenv/config";
import { MongoClient } from "mongodb";
import { createApp } from "./app.js";

const mongoUri = process.env.MONGODB_URI;
const jwtSecret = process.env.JWT_SECRET;
const port = Number(process.env.PORT || 4000);

if (!mongoUri) throw new Error("MONGODB_URI must be configured.");
if (!jwtSecret || jwtSecret.length < 32) {
  throw new Error("JWT_SECRET must be configured with at least 32 characters.");
}


const client = new MongoClient(mongoUri);
await client.connect();
const db = client.db(process.env.MONGODB_DB || "studiospace");

await Promise.all([
  db.collection("users").createIndex({ email: 1 }, { unique: true }),
  db.collection("studios").createIndex({ createdAt: -1 }),
  db.collection("bookings").createIndex({ studioId: 1, status: 1, startAt: 1, endAt: 1 }),
]);

const app = createApp({ db, jwtSecret });
const server = app.listen(port, () => {
  console.log(`StudioSpace API listening on port ${port}`);
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    server.close(async () => {
      await client.close();
      process.exit(0);
    });
  });
}
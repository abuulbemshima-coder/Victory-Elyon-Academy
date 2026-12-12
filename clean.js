
const dns=require('dns');
dns.setServers(['8.8.8.8','1.1.1.1']);
require('dotenv').config();
const { MongoClient } = require('mongodb');

// It will use the exact same URI your server.js uses
const uri = process.env.MONGO_URI || process.env.MONGODB_URI || process.env.DATABASE_URL;

console.log("Using URI starting with:", uri ? uri.slice(0, 20) + "..." : "NOT FOUND - check .env");

async function run() {
  if (!uri) {
    console.log("No MONGO_URI found in .env. Open .env and check the variable name.");
    return;
  }
  const client = new MongoClient(uri);
  await client.connect();
  const db = client.db("elyon");
  
  console.log("Before:", await db.collection("students").countDocuments());

  const result = await db.collection("students").deleteMany({ admissionNo: null });
  console.log(`Deleted ${result.deletedCount} bad students`);

  try {
    await db.collection("students").dropIndex("admissionNo_1");
    console.log("Dropped bad index");
  } catch (e) {
    console.log("Index already gone:", e.message);
  }

  console.log("DONE - Now restart your server");
  await client.close();
}
run().catch(e => console.log("ERROR:", e.message));

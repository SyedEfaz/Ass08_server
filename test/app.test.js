import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import request from "supertest";
import { ObjectId } from "mongodb";
import { createApp } from "../app.js";

const jwtSecret = "test-secret-with-more-than-thirty-two-characters";

function matches(document, query) {
  return Object.entries(query).every(([key, expected]) => {
    if (key === "$or") return expected.some((condition) => matches(document, condition));
    const actual = document[key];
    if (expected && typeof expected === "object" && !(expected instanceof Date) && !(expected instanceof ObjectId)) {
      return Object.entries(expected).every(([operator, value]) => {
        if (operator === "$lt") return actual < value;
        if (operator === "$gt") return actual > value;
        if (operator === "$ne") return actual?.toString() !== value?.toString();
        if (operator === "$regex") return new RegExp(value, expected.$options || "").test(actual || "");
        if (operator === "$options") return true;
        return false;
      });
    }
    return actual?.toString() === expected?.toString();
  });
}

function createMemoryDatabase() {
  const collections = new Map();
  return {
    collection(name) {
      if (collections.has(name)) return collections.get(name);
      const documents = [];
      const collection = {
        async findOne(query) {
          return documents.find((document) => matches(document, query)) || null;
        },
        async insertOne(document) {
          document._id ||= new ObjectId();
          documents.push(document);
          return { insertedId: document._id };
        },
        find(query) {
          let result = documents.filter((document) => matches(document, query));
          const cursor = {
            sort(fields) {
              const [[key, direction]] = Object.entries(fields);
              result = [...result].sort((a, b) => {
                const left = a[key] instanceof Date ? a[key].getTime() : a[key];
                const right = b[key] instanceof Date ? b[key].getTime() : b[key];
                return left > right ? direction : left < right ? -direction : 0;
              });
              return cursor;
            },
            limit(count) {
              result = result.slice(0, count);
              return cursor;
            },
            async toArray() {
              return result;
            },
          };
          return cursor;
        },
        async findOneAndUpdate(query, update) {
          const document = documents.find((item) => matches(item, query));
          if (!document) return null;
          Object.assign(document, update.$set);
          return document;
        },
        async updateOne(query, update) {
          const document = documents.find((item) => matches(item, query));
          if (!document) return { matchedCount: 0 };
          Object.assign(document, update.$set);
          return { matchedCount: 1 };
        },
        async deleteOne(query) {
          const index = documents.findIndex((document) => matches(document, query));
          if (index < 0) return { deletedCount: 0 };
          documents.splice(index, 1);
          return { deletedCount: 1 };
        },
      };
      collections.set(name, collection);
      return collection;
    },
  };
}

function setup() {
  const db = createMemoryDatabase();
  return { db, app: createApp({ db, jwtSecret, secureCookies: false }) };
}

test("registration rejects passwords that do not meet the stated rules", async () => {
  const { app, db } = setup();
  const response = await request(app).post("/api/auth/register").send({
    name: "Riley",
    email: "riley@example.com",
    password: "lowercase",
  });

  assert.equal(response.status, 400);
  assert.match(response.body.error, /uppercase and a lowercase/i);
  assert.equal(await db.collection("users").findOne({ email: "riley@example.com" }), null);
});

test("studio creation requires the HTTP-only session and takes host identity from it", async () => {
  const { app, db } = setup();
  const client = request.agent(app);
  const registration = await client.post("/api/auth/register").send({
    name: "Riley",
    email: "Riley@example.com",
    password: "StudioPass1",
  });
  assert.equal(registration.status, 201);
  assert.match(registration.headers["set-cookie"][0], /HttpOnly/i);

  const unauthorized = await request(app).post("/api/studios").send({});
  assert.equal(unauthorized.status, 401);

  const response = await client.post("/api/studios").send({
    title: "Daylight Loft",
    category: "Photo Studio",
    hourlyRate: 45,
    location: "Brooklyn",
    imageUrl: "https://images.example.com/loft.jpg",
    ownerEmail: "attacker@example.com",
  });
  assert.equal(response.status, 201);
  assert.equal(response.body.ownerEmail, "riley@example.com");
  assert.notEqual(response.body.ownerEmail, "attacker@example.com");
  assert.equal((await db.collection("studios").findOne({ title: "Daylight Loft" })).hourlyRate, 45);
  const listings = await client.get("/api/my-listings");
  assert.equal(listings.status, 200);
  assert.equal(listings.body.length, 1);
});

test("booking rejects overlapping time when an existing reservation is confirmed", async () => {
  const { app, db } = setup();
  const client = request.agent(app);
  const registration = await client.post("/api/auth/register").send({
    name: "Guest",
    email: "guest@example.com",
    password: "GuestPass1",
  });
  assert.equal(registration.status, 201);

  const studioId = new ObjectId();
  const startAt = new Date("2026-12-10T10:00:00.000Z");
  const endAt = new Date("2026-12-10T12:00:00.000Z");
  await db.collection("studios").insertOne({
    _id: studioId,
    title: "Sound Room",
    imageUrl: "https://images.example.com/room.jpg",
    ownerUserId: randomUUID(),
    ownerEmail: "host@example.com",
  });

  const first = await client.post("/api/bookings").send({
    studioId: studioId.toString(),
    startAt,
    endAt,
  });
  assert.equal(first.status, 201);
  assert.equal(first.body.status, "Pending");

  await db.collection("bookings").updateOne(
    { _id: new ObjectId(first.body._id) },
    { $set: { status: "Confirmed" } },
  );
  const overlapping = await client.post("/api/bookings").send({
    studioId: studioId.toString(),
    startAt: "2026-12-10T11:00:00.000Z",
    endAt: "2026-12-10T13:00:00.000Z",
  });
  assert.equal(overlapping.status, 409);
  assert.match(overlapping.body.error, /already booked/i);
});

test("featured studios query is capped at six items", async () => {
  const { app, db } = setup();
  for (let index = 0; index < 8; index += 1) {
    await db.collection("studios").insertOne({
      title: `Studio ${index}`,
      rating: index,
      createdAt: new Date(index),
    });
  }
  const response = await request(app).get("/api/studios/featured");
  assert.equal(response.status, 200);
  assert.equal(response.body.length, 6);
  assert.equal(response.body[0].rating, 7);
});

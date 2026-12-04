import bcrypt from "bcryptjs";
import cookieParser from "cookie-parser";
import cors from "cors";
import { ObjectId } from "mongodb";
import { OAuth2Client } from "google-auth-library";
import jwt from "jsonwebtoken";
import express from "express";

const COOKIE_NAME = "studiospace_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60 * 1000;



const BOOKING_STATUSES = new Set(["Pending", "Confirmed", "Completed", "Cancelled"]);

function httpError(status, message) {



  const error = new Error(message);
  error.status = status;



  return error;
}

function validEmail(value) {


  return typeof value === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function validPassword(value) {


  
  return typeof value === "string" &&
    value.length >= 6 &&
    /[A-Z]/.test(value) &&
    /[a-z]/.test(value);
}

function validImageUrl(value) {
  if (typeof value !== "string") return false;
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

function safeUser(user) {
  return {
    id: user._id.toString(),
    name: user.name,
    email: user.email,
    photoURL: user.photoURL || "",
  };
}

function parseStudio(body, { partial = false } = {}) {
  const fields = ["title", "category", "hourlyRate", "location", "imageUrl"];
  if (!partial && fields.some((field) => body[field] === undefined || body[field] === "")) {
    throw httpError(400, "Title, category, hourly rate, location, and image URL are required.");
  }

  const studio = {};
  if (body.title !== undefined) {
    if (typeof body.title !== "string" || !body.title.trim()) throw httpError(400, "Title is required.");
    studio.title = body.title.trim();
  }
  if (body.category !== undefined) {
    if (typeof body.category !== "string" || !body.category.trim()) throw httpError(400, "Category is required.");
    studio.category = body.category.trim();
  }
  if (body.hourlyRate !== undefined) {
    const amount = Number(body.hourlyRate);
    if (!Number.isFinite(amount) || amount < 0) throw httpError(400, "Hourly rate must be a non-negative number.");
    studio.hourlyRate = amount;
  }
  if (body.securityDeposit !== undefined) {
    const amount = Number(body.securityDeposit);
    if (!Number.isFinite(amount) || amount < 0) throw httpError(400, "Security deposit must be a non-negative number.");
    studio.securityDeposit = amount;
  }
  if (body.maxCapacity !== undefined) {
    const capacity = Number(body.maxCapacity);
    if (!Number.isInteger(capacity) || capacity < 1) throw httpError(400, "Maximum capacity must be a positive whole number.");
    studio.maxCapacity = capacity;
  }
  if (body.location !== undefined) {
    if (typeof body.location !== "string" || !body.location.trim()) throw httpError(400, "Location is required.");
    studio.location = body.location.trim();
  }
  if (body.address !== undefined) studio.address = String(body.address).trim();
  if (body.imageUrl !== undefined) {
    if (!validImageUrl(body.imageUrl)) throw httpError(400, "Image URL must be a valid HTTP or HTTPS URL.");
    studio.imageUrl = body.imageUrl;
  }
  if (body.amenities !== undefined) {
    if (!Array.isArray(body.amenities) || body.amenities.some((item) => typeof item !== "string")) {
      throw httpError(400, "Amenities must be a list of strings.");
    }
    studio.amenities = [...new Set(body.amenities.map((item) => item.trim()).filter(Boolean))];
  }
  if (body.overview !== undefined) {
    if (typeof body.overview !== "string") throw httpError(400, "Overview must be text.");
    studio.overview = body.overview.trim();
  }
  return studio;
}

function objectId(id) {
  if (!ObjectId.isValid(id)) throw httpError(400, "Invalid ID.");
  return new ObjectId(id);
}

export function createApp({
  db,
  jwtSecret = process.env.JWT_SECRET,
  googleClientId = process.env.GOOGLE_CLIENT_ID,
  clientOrigins = (process.env.CLIENT_ORIGIN || "http://localhost:3000").split(",").map((origin) => origin.trim()),
  secureCookies = process.env.NODE_ENV === "production",
} = {}) {
  if (!db) throw new Error("A connected MongoDB database is required.");
  if (!jwtSecret || jwtSecret.length < 32) throw new Error("JWT_SECRET must be configured with at least 32 characters.");

  const app = express();
  const googleClient = new OAuth2Client(googleClientId);
  const corsOrigins = new Set(clientOrigins);

  app.use(cors({
    origin(origin, callback) {
      if (!origin || corsOrigins.has(origin)) return callback(null, true);
      const error = httpError(403, "Origin is not allowed.");
      callback(error);
    },
    credentials: true,
  }));
  app.use(express.json({ limit: "1mb" }));
  app.use(cookieParser());

  function setSessionCookie(res, user) {
    const token = jwt.sign(
      { email: user.email, name: user.name },
      jwtSecret,
      { subject: user._id.toString(), expiresIn: "7d" },
    );
    res.cookie(COOKIE_NAME, token, {
      httpOnly: true,
      secure: secureCookies,
      sameSite: "lax",
      maxAge: COOKIE_MAX_AGE,
      path: "/",
    });
  }

  function requireAuth(req, _res, next) {
    const token = req.cookies[COOKIE_NAME];
    if (!token) return next(httpError(401, "Authentication is required."));
    try {
      const payload = jwt.verify(token, jwtSecret);
      if (!payload || typeof payload !== "object" || typeof payload.sub !== "string") {
        return next(httpError(401, "Invalid authentication token."));
      }
      req.user = {
        id: payload.sub,
        email: payload.email,
        name: payload.name,
      };
      return next();
    } catch {
      return next(httpError(401, "Invalid or expired authentication token."));
    }
  }

  async function requireStudioOwner(req, studioId) {
    const studio = await db.collection("studios").findOne({ _id: studioId });
    if (!studio) throw httpError(404, "Studio not found.");
    if (studio.ownerUserId !== req.user.id) throw httpError(403, "You do not own this studio.");
    return studio;
  }

  app.get("/api/health", (_req, res) => res.json({ status: "ok" }));

  app.post("/api/auth/register", async (req, res) => {
    const { name, email, password, photoURL = "" } = req.body;
    if (typeof name !== "string" || !name.trim()) throw httpError(400, "Name is required.");
    if (!validEmail(email)) throw httpError(400, "A valid email is required.");
    if (!validPassword(password)) {
      throw httpError(400, "Password must be at least 6 characters and include an uppercase and a lowercase letter.");
    }
    if (photoURL && !validImageUrl(photoURL)) throw httpError(400, "Photo URL must be a valid HTTP or HTTPS URL.");

    const normalizedEmail = email.trim().toLowerCase();
    const users = db.collection("users");
    if (await users.findOne({ email: normalizedEmail })) throw httpError(409, "An account with this email already exists.");
    const user = {
      name: name.trim(),
      email: normalizedEmail,
      photoURL,
      passwordHash: await bcrypt.hash(password, 12),
      createdAt: new Date(),
    };
    try {
      const result = await users.insertOne(user);
      user._id = result.insertedId;
    } catch (error) {
      if (error.code === 11000) throw httpError(409, "An account with this email already exists.");
      throw error;
    }
    setSessionCookie(res, user);
    res.status(201).json({ user: safeUser(user) });
  });

  app.post("/api/auth/login", async (req, res) => {
    const { email, password } = req.body;
    if (!validEmail(email) || typeof password !== "string") throw httpError(400, "Email and password are required.");
    const user = await db.collection("users").findOne({ email: email.trim().toLowerCase() });
    if (!user || !user.passwordHash || !(await bcrypt.compare(password, user.passwordHash))) {
      throw httpError(401, "Email or password is incorrect.");
    }
    setSessionCookie(res, user);
    res.json({ user: safeUser(user) });
  });

  app.post("/api/auth/google", async (req, res) => {
    if (!googleClientId) throw httpError(503, "Google sign-in is not configured.");
    const { credential } = req.body;
    if (typeof credential !== "string" || !credential) throw httpError(400, "Google credential is required.");
    let payload;
    try {
      const ticket = await googleClient.verifyIdToken({ idToken: credential, audience: googleClientId });
      payload = ticket.getPayload();
    } catch {
      throw httpError(401, "Google credential could not be verified.");
    }
    if (!payload?.email || payload.email_verified !== true) throw httpError(401, "A verified Google email is required.");

    const email = payload.email.toLowerCase();
    const users = db.collection("users");
    let user = await users.findOne({ email });
    if (!user) {
      user = {
        name: payload.name || email,
        email,
        photoURL: payload.picture || "",
        authProvider: "google",
        createdAt: new Date(),
      };
      const result = await users.insertOne(user);
      user._id = result.insertedId;
    }
    setSessionCookie(res, user);
    res.json({ user: safeUser(user) });
  });

  app.post("/api/auth/logout", (_req, res) => {
    res.clearCookie(COOKIE_NAME, {
      httpOnly: true,
      secure: secureCookies,
      sameSite: "lax",
      path: "/",
    });
    res.status(204).end();
  });

  app.get("/api/auth/me", requireAuth, async (req, res) => {
    const user = await db.collection("users").findOne({ _id: objectId(req.user.id) });
    if (!user) throw httpError(401, "Account no longer exists.");
    res.json({ user: safeUser(user) });
  });

  app.get("/api/studios/featured", async (_req, res) => {
    const studios = await db.collection("studios")
      .find({})
      .sort({ rating: -1, createdAt: -1 })
      .limit(6)
      .toArray();
    res.json(studios);
  });

  app.get("/api/studios", async (req, res) => {
    const filter = {};
    if (typeof req.query.category === "string" && req.query.category.trim()) {
      filter.category = req.query.category.trim();
    }
    if (typeof req.query.q === "string" && req.query.q.trim()) {
      const query = req.query.q.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      filter.$or = [
        { title: { $regex: query, $options: "i" } },
        { location: { $regex: query, $options: "i" } },
        { category: { $regex: query, $options: "i" } },
      ];
    }
    const requestedLimit = Number.parseInt(req.query.limit, 10);
    const limit = Number.isInteger(requestedLimit) && requestedLimit > 0
      ? Math.min(requestedLimit, 100)
      : 50;
    const sort = req.query.sort === "rating"
      ? { rating: -1, createdAt: -1 }
      : { createdAt: -1 };
    const studios = await db.collection("studios").find(filter).sort(sort).limit(limit).toArray();
    res.json(studios);
  });

  app.get("/api/my-listings", requireAuth, async (req, res) => {
    const studios = await db.collection("studios")
      .find({ ownerUserId: req.user.id })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(studios);
  });

  app.get("/api/studios/:id", async (req, res) => {
    const studio = await db.collection("studios").findOne({ _id: objectId(req.params.id) });
    if (!studio) throw httpError(404, "Studio not found.");
    res.json(studio);
  });

  app.post("/api/studios", requireAuth, async (req, res) => {
    const studio = {
      ...parseStudio(req.body),
      ownerUserId: req.user.id,
      ownerEmail: req.user.email,
      ownerName: req.user.name,
      rating: 0,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    const result = await db.collection("studios").insertOne(studio);
    res.status(201).json({ ...studio, _id: result.insertedId });
  });

  app.patch("/api/studios/:id", requireAuth, async (req, res) => {
    const id = objectId(req.params.id);
    await requireStudioOwner(req, id);
    const changes = parseStudio(req.body, { partial: true });
    if (Object.keys(changes).length === 0) throw httpError(400, "At least one editable field is required.");
    changes.updatedAt = new Date();
    const result = await db.collection("studios").findOneAndUpdate(
      { _id: id, ownerUserId: req.user.id },
      { $set: changes },
      { returnDocument: "after" },
    );
    res.json(result);
  });

  app.delete("/api/studios/:id", requireAuth, async (req, res) => {
    const id = objectId(req.params.id);
    await requireStudioOwner(req, id);
    await db.collection("studios").deleteOne({ _id: id, ownerUserId: req.user.id });
    res.status(204).end();
  });

  app.get("/api/studios/:id/bookings", requireAuth, async (req, res) => {
    const studioId = objectId(req.params.id);
    await requireStudioOwner(req, studioId);
    const bookings = await db.collection("bookings")
      .find({ studioId: studioId.toString() })
      .sort({ startAt: 1 })
      .toArray();
    res.json(bookings);
  });

  app.post("/api/bookings", requireAuth, async (req, res) => {
    const { studioId, startAt, endAt } = req.body;
    const id = typeof studioId === "string" ? objectId(studioId) : null;
    if (!id) throw httpError(400, "A valid studio ID is required.");
    const start = new Date(startAt);
    const end = new Date(endAt);
    if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || start >= end) {
      throw httpError(400, "A valid booking start and end time are required.");
    }
    const studio = await db.collection("studios").findOne({ _id: id });
    if (!studio) throw httpError(404, "Studio not found.");
    if (studio.ownerUserId === req.user.id) throw httpError(400, "You cannot book your own studio.");

    const studioIdString = id.toString();
    const overlap = await db.collection("bookings").findOne({
      studioId: studioIdString,
      status: "Confirmed",
      startAt: { $lt: end },
      endAt: { $gt: start },
    });
    if (overlap) throw httpError(409, "This studio is already booked for part of that time.");

    const booking = {
      studioId: studioIdString,
      studioTitle: studio.title,
      studioImageUrl: studio.imageUrl,
      ownerUserId: studio.ownerUserId,
      ownerEmail: studio.ownerEmail,
      userId: req.user.id,
      userEmail: req.user.email,
      userName: req.user.name,
      startAt: start,
      endAt: end,
      status: "Pending",
      createdAt: new Date(),
    };
    const result = await db.collection("bookings").insertOne(booking);
    res.status(201).json({ ...booking, _id: result.insertedId });
  });

  app.get("/api/bookings", requireAuth, async (req, res) => {
    const bookings = await db.collection("bookings")
      .find({ userId: req.user.id })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(bookings);
  });

  app.patch("/api/bookings/:id/cancel", requireAuth, async (req, res) => {
    const id = objectId(req.params.id);
    const bookings = db.collection("bookings");
    const booking = await bookings.findOne({ _id: id });
    if (!booking) throw httpError(404, "Booking not found.");
    if (booking.userId !== req.user.id) throw httpError(403, "You cannot cancel this booking.");
    if (booking.status !== "Pending") throw httpError(409, "Only pending bookings can be cancelled.");
    await bookings.updateOne({ _id: id, status: "Pending" }, { $set: { status: "Cancelled", updatedAt: new Date() } });
    res.json({ ...booking, status: "Cancelled" });
  });

  app.patch("/api/bookings/:id/status", requireAuth, async (req, res) => {
    const id = objectId(req.params.id);
    const status = req.body.status;
    if (!BOOKING_STATUSES.has(status) || status === "Pending") {
      throw httpError(400, "Status must be Confirmed, Completed, or Cancelled.");
    }
    const bookings = db.collection("bookings");
    const booking = await bookings.findOne({ _id: id });
    if (!booking) throw httpError(404, "Booking not found.");
    const studio = await db.collection("studios").findOne({ _id: objectId(booking.studioId) });
    if (!studio || studio.ownerUserId !== req.user.id) throw httpError(403, "Only the studio host can update this booking.");
    if (status === "Completed" && booking.status !== "Confirmed") {
      throw httpError(409, "Only confirmed bookings can be completed.");
    }
    if (status === "Confirmed") {
      const overlap = await bookings.findOne({
        _id: { $ne: id },
        studioId: booking.studioId,
        status: "Confirmed",
        startAt: { $lt: booking.endAt },
        endAt: { $gt: booking.startAt },
      });
      if (overlap) throw httpError(409, "This studio is already booked for part of that time.");
    }
    await bookings.updateOne({ _id: id }, { $set: { status, updatedAt: new Date() } });
    res.json({ ...booking, status, updatedAt: new Date() });
  });

  app.use((req, _res, next) => next(httpError(404, `Route not found: ${req.method} ${req.path}`)));
  app.use((error, _req, res, _next) => {
    const status = Number.isInteger(error.status) ? error.status : 500;
    if (status >= 500) console.error(error);
    res.status(status).json({
      error: status >= 500 ? "Internal server error." : error.message,
    });
  });

  return app;
}

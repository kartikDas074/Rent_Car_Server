const express = require("express");
const dotenv = require("dotenv");
const helmet = require("helmet");
const { createRemoteJWKSet, jwtVerify } = require("jose-cjs");
const cors = require("cors");
const { z } = require("zod");

const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");

dotenv.config();

let stripeInstance = null;
const getStripe = () => {
  const key = (process.env.STRIPE_SECRET_KEY || "").trim();
  if (!key) {
    throw new ApiError(500, "STRIPE_SECRET_KEY is not configured");
  }
  if (!stripeInstance) {
    stripeInstance = require("stripe")(key);
  }
  return stripeInstance;
};

// Keep a lazy proxy so existing `stripe.*` calls work safely on Vercel cold starts
// and do not crash module import if STRIPE_SECRET_KEY is missing during checks.
const stripe = new Proxy(
  {},
  {
    get(_target, prop) {
      const instance = getStripe();
      const value = instance[prop];
      return typeof value === "function" ? value.bind(instance) : value;
    },
  },
);

const app = express();
const PORT = process.env.PORT || 5000;

app.disable("x-powered-by");

// Utils.........................................................
class ApiError extends Error {
  constructor(statusCode, message, errors = null) {
    super(message);

    this.name = "ApiError";
    this.statusCode = statusCode;
    this.errors = errors;

    Error.captureStackTrace(this, this.constructor);
  }
}

// Security & CORS Middleware....................................
app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
  }),
);

const normalizeOrigin = (value) => {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  try {
    return new URL(trimmed).origin;
  } catch {
    return null;
  }
};

const getAllowedOrigins = () => {
  const origins = new Set();
  const candidates = [
    process.env.CLIENT_URL,
    process.env.BETTER_AUTH_URL,
    ...(process.env.CORS_ORIGINS || "").split(","),
  ];
  for (const candidate of candidates) {
    const origin = normalizeOrigin(candidate);
    if (origin) origins.add(origin);
  }
  if (process.env.NODE_ENV !== "production") {
    origins.add("http://localhost:3000");
    origins.add("http://127.0.0.1:3000");
  }
  return origins;
};

const allowedOrigins = getAllowedOrigins();

app.use(
  cors({
    origin: (origin, callback) => {
      // Allow server-to-server requests (Stripe webhooks, health checks, curl)
      if (!origin) return callback(null, true);
      if (allowedOrigins.has(origin)) return callback(null, true);
      return callback(new ApiError(403, "Origin is not allowed by CORS policy"));
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "stripe-signature"],
  }),
);

// MongoDB Serverless-Safe Connection Cache......................
let client = null;
let connectPromise = null;
let DB = null;
let vehicleCollection = null;
let userCollection = null;
let bookingCollection = null;

const getDatabaseName = () => {
  const dbName = (process.env.DATABASE || "").trim();
  if (!dbName) {
    throw new ApiError(500, "DATABASE environment variable is not configured");
  }
  return dbName;
};

const ensureDbConnection = async () => {
  if (DB && vehicleCollection && userCollection && bookingCollection) {
    return DB;
  }

  if (!connectPromise) {
    connectPromise = (async () => {
      const uri = (process.env.MONGODB_URI || "").trim();
      if (!uri) {
        throw new ApiError(
          500,
          "MONGODB_URI environment variable is not configured",
        );
      }
      const dbName = getDatabaseName();

      if (!client) {
        client = new MongoClient(uri, {
          serverApi: {
            version: ServerApiVersion.v1,
            strict: true,
            deprecationErrors: true,
          },
          maxPoolSize: 10,
        });
      }

      await client.connect();
      const db = client.db(dbName);
      DB = db;
      vehicleCollection = db.collection("vehicle");
      userCollection = db.collection("user");
      bookingCollection = db.collection("booking");
      return db;
    })().catch((error) => {
      // Reset cached promise so subsequent requests can retry transient failures.
      connectPromise = null;
      throw error;
    });
  }

  return connectPromise;
};

// Authentication Validation.....................................
const issuer = normalizeOrigin(process.env.BETTER_AUTH_URL);
const jwks = issuer
  ? createRemoteJWKSet(new URL("/api/auth/jwks", issuer))
  : null;

const requireAuth = async (req, res, next) => {
  if (!issuer || !jwks) {
    return next(new ApiError(500, "Authentication issuer is not configured"));
  }

  const authorization = req.headers.authorization;

  if (!authorization) {
    return next(new ApiError(401, "Authentication required"));
  }

  const [scheme, token, ...extraParts] = authorization.split(" ");

  if (scheme !== "Bearer" || !token || extraParts.length > 0) {
    return next(new ApiError(401, "Invalid authorization header"));
  }

  let payload;

  try {
    ({ payload } = await jwtVerify(token, jwks, {
      issuer,
      audience: issuer,
    }));
  } catch {
    return next(new ApiError(401, "Invalid or expired authentication token"));
  }

  if (typeof payload.sub !== "string" || !ObjectId.isValid(payload.sub)) {
    return next(new ApiError(401, "Invalid authentication token"));
  }

  try {
    const db = await ensureDbConnection();
    const user = await db
      .collection("user")
      .findOne(
        { _id: new ObjectId(payload.sub) },
        {
          projection: {
            name: 1,
            email: 1,
            image: 1,
            role: 1,
          },
        },
      );

    if (!user) {
      console.warn("[Auth] Token subject not found in user collection", {
        database: getDatabaseName(),
      });
      return next(new ApiError(401, "Authentication account no longer exists"));
    }
    if (user.role === "blocked") {
      return next(new ApiError(403, "Your account has been blocked."));
    }

    req.user = {
      ...payload,
      sub: user._id.toString(),
      name: user.name || "",
      email: user.email || "",
      image: user.image || "",
      role: user.role || "USER",
    };

    return next();
  } catch (error) {
    return next(error);
  }
};

// Role Verification.............................................
const requireRole = (...roles) => {
  return (req, res, next) => {
    if (!req.user) {
      return next(new ApiError(401, "Authentication required"));
    }

    if (typeof req.user.role !== "string" || !roles.includes(req.user.role)) {
      return next(
        new ApiError(403, "You do not have permission to perform this action"),
      );
    }

    next();
  };
};

// Zod Validation................................................
const { vehicleSchema } = require("./vehicle.schema");

// Date Parse....................................................
const isValidDateOnly = (value) => {
  if (typeof value !== "string") return false;

  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }

  const date = new Date(`${value}T00:00:00.000Z`);

  return (
    !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value
  );
};

const getRentalDays = (startDate, endDate) => {
  const start = new Date(`${startDate}T00:00:00.000Z`);
  const end = new Date(`${endDate}T00:00:00.000Z`);

  return Math.round((end - start) / (1000 * 60 * 60 * 24));
};

const toStripeMinorUnits = (amount) => {
  const numericAmount = Number(amount);
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) return null;

  const minorUnits = Math.round(numericAmount * 100);
  return Number.isSafeInteger(minorUnits) ? minorUnits : null;
};

// Health & Root Routes..........................................
app.get("/", (req, res) => {
  res.status(200).json({
    success: true,
    message: "RideNest API is running",
  });
});

app.get(["/health", "/api/v1/health"], (req, res) => {
  res.status(200).json({
    success: true,
    status: "ok",
    timestamp: new Date().toISOString(),
  });
});

// Ensure MongoDB connection before all /api/v1 routes (without reading req body)
app.use("/api/v1", async (req, res, next) => {
  try {
    await ensureDbConnection();
    return next();
  } catch (error) {
    return next(error);
  }
});

// Route helpers registered synchronously for Vercel serverless compatibility.
const checkoutSessionMatchesBooking = (booking, session) => {
      const bookingId = booking._id.toString();
      const expectedAmount = toStripeMinorUnits(booking.totalAmount);

      return (
        session.id === booking.stripeSessionId &&
        session.mode === "payment" &&
        session.client_reference_id === bookingId &&
        session.metadata?.bookingId === bookingId &&
        session.metadata?.customerId === booking.customerId &&
        expectedAmount !== null &&
        session.amount_total === expectedAmount &&
        typeof booking.currency === "string" &&
        session.currency?.toUpperCase() === booking.currency.toUpperCase()
      );
    };

    const safeBookingResponse = (booking) => {
      if (!booking) return booking;
      const safeBooking = { ...booking };
      delete safeBooking.customerId;
      delete safeBooking.holdExpiresAt;
      delete safeBooking.stripeSessionId;
      delete safeBooking.stripePaymentIntentId;
      delete safeBooking.stripeEventIds;
      if (safeBooking.refund) {
        safeBooking.refund = { ...safeBooking.refund };
        delete safeBooking.refund.stripeRefundId;
      }
      return safeBooking;
    };

    const syncVerifiedPayment = async (booking, checkoutSession, eventId) => {
      const session = client.startSession();
      let updatedBooking;

      try {
        await session.withTransaction(async () => {
          const currentBooking = await bookingCollection.findOne(
            { _id: booking._id },
            { session },
          );
          if (!currentBooking) {
            throw new ApiError(404, "Booking not found");
          }

          if (
            !checkoutSessionMatchesBooking(currentBooking, checkoutSession) ||
            checkoutSession.status !== "complete" ||
            checkoutSession.payment_status !== "paid"
          ) {
            throw new ApiError(
              409,
              "Checkout Session is not verified for booking",
            );
          }

          if (
            currentBooking.paymentStatus === "paid" ||
            currentBooking.paymentStatus === "refunded" ||
            currentBooking.paymentStatus === "partially_refunded"
          ) {
            updatedBooking = currentBooking;
            return;
          }

          const paymentIntentId =
            typeof checkoutSession.payment_intent === "string"
              ? checkoutSession.payment_intent
              : checkoutSession.payment_intent?.id;
          if (!paymentIntentId) {
            throw new ApiError(
              409,
              "Verified Checkout Session has no PaymentIntent",
            );
          }

          const eligiblePendingPayment =
            currentBooking.status === "pending_payment" &&
            currentBooking.paymentStatus === "unpaid";
          const latePayment =
            ["expired", "rejected"].includes(currentBooking.status) &&
            ["unpaid", "failed"].includes(currentBooking.paymentStatus);
          if (!eligiblePendingPayment && !latePayment) {
            updatedBooking = currentBooking;
            return;
          }

          if (
            eventId &&
            Array.isArray(currentBooking.stripeEventIds) &&
            currentBooking.stripeEventIds.includes(eventId)
          ) {
            updatedBooking = currentBooking;
            return;
          }

          const now = new Date();
          const holdExpiresAt = new Date(currentBooking.holdExpiresAt);
          const holdExpired =
            Number.isNaN(holdExpiresAt.getTime()) ||
            holdExpiresAt.getTime() <= now.getTime();

          const vehicleLock = await vehicleCollection.updateOne(
            { _id: currentBooking.vehicleId },
            {
              $inc: { bookingVersion: 1 },
              $set: { updatedAt: now },
            },
            { session },
          );

          const conflictingBooking =
            vehicleLock.matchedCount === 1
              ? await bookingCollection.findOne(
                  {
                    _id: { $ne: currentBooking._id },
                    vehicleId: currentBooking.vehicleId,
                    startDate: { $lt: currentBooking.endDate },
                    endDate: { $gt: currentBooking.startDate },
                    $or: [
                      {
                        status: {
                          $in: ["confirmed", "pending_owner_approval"],
                        },
                      },
                      {
                        status: "pending_payment",
                        holdExpiresAt: { $gt: now },
                      },
                    ],
                  },
                  { session, projection: { _id: 1 } },
                )
              : { _id: null };
          const refundReviewRequired =
            latePayment || holdExpired || Boolean(conflictingBooking);
          const setFields = {
            status: refundReviewRequired
              ? "rejected"
              : "pending_owner_approval",
            paymentStatus: "paid",
            paidAt: now,
            updatedAt: now,
          };

          if (paymentIntentId) {
            setFields.stripePaymentIntentId = paymentIntentId;
          }
          if (refundReviewRequired) {
            setFields.paymentReviewStatus = "refund_required";
          }

          const update = { $set: setFields };
          if (!refundReviewRequired) {
            update.$unset = { paymentReviewStatus: "" };
          }
          if (eventId) {
            update.$addToSet = { stripeEventIds: eventId };
          }

          const updateResult = await bookingCollection.updateOne(
            {
              _id: currentBooking._id,
              customerId: currentBooking.customerId,
              stripeSessionId: checkoutSession.id,
              status: currentBooking.status,
              paymentStatus: currentBooking.paymentStatus,
              ...(eventId ? { stripeEventIds: { $ne: eventId } } : {}),
            },
            update,
            { session },
          );

          updatedBooking = await bookingCollection.findOne(
            { _id: currentBooking._id },
            { session },
          );

          if (updateResult.matchedCount !== 1 && !updatedBooking) {
            throw new ApiError(409, "Booking changed during payment update");
          }
        });

        return updatedBooking;
      } finally {
        await session.endSession();
      }
    };

    const executeRefundAttempt = async (booking, attempt) => {
      const expectedAmount = toStripeMinorUnits(booking.totalAmount);
      if (!booking.stripePaymentIntentId || expectedAmount === null) {
        throw new ApiError(409, "Booking cannot be refunded");
      }

      const now = new Date();
      let refund;
      try {
        refund = await stripe.refunds.create(
          {
            payment_intent: booking.stripePaymentIntentId,
            metadata: {
              bookingId: booking._id.toString(),
              reason: booking.refund?.reason || "owner_rejected",
              attempt: String(attempt),
            },
          },
          {
            idempotencyKey: `booking-${booking._id.toString()}-refund-${attempt}`,
          },
        );
      } catch (error) {
        await bookingCollection.updateOne(
          {
            _id: booking._id,
            "refund.attempt": attempt,
            "refund.status": "pending",
            stripePaymentIntentId: booking.stripePaymentIntentId,
          },
          {
            $set: {
              "refund.status": "failed",
              "refund.failureReason": String(
                error.message || "Stripe refund failed",
              ).slice(0, 300),
              "refund.completedAt": null,
              paymentReviewStatus: "refund_required",
              updatedAt: new Date(),
            },
          },
        );
        const latestBooking = await bookingCollection.findOne({
          _id: booking._id,
        });
        if (
          latestBooking?.refund?.attempt === attempt &&
          latestBooking.refund.status === "succeeded" &&
          latestBooking.paymentStatus === "refunded"
        ) {
          return latestBooking;
        }
        throw error;
      }

      const refundStatus =
        refund.status === "succeeded"
          ? "succeeded"
          : refund.status === "pending"
            ? "pending"
            : "failed";
      const refundAmount = Number(refund.amount);
      const refundCurrency = refund.currency?.toUpperCase();
      const amountMatches =
        Number.isSafeInteger(refundAmount) &&
        refundAmount > 0 &&
        refundAmount <= expectedAmount &&
        refundCurrency === booking.currency?.toUpperCase();
      const setFields = {
        "refund.stripeRefundId": refund.id,
        "refund.amount": Number.isSafeInteger(refundAmount)
          ? refundAmount / 100
          : 0,
        "refund.currency": refundCurrency || booking.currency,
        "refund.status": refundStatus,
        "refund.completedAt": refundStatus === "succeeded" ? now : null,
        "refund.failureReason":
          refundStatus === "failed" ? "Stripe reported a failed refund" : null,
        updatedAt: now,
      };
      if (refundStatus === "failed") {
        setFields.paymentReviewStatus = "refund_required";
      }
      if (refundStatus === "succeeded") {
        setFields.paymentStatus =
          amountMatches && refundAmount === expectedAmount
            ? "refunded"
            : "partially_refunded";
        if (!amountMatches || refundAmount !== expectedAmount) {
          setFields.paymentReviewStatus = "refund_amount_mismatch";
        } else if (booking.paymentReviewStatus) {
          setFields.paymentReviewStatus = "resolved";
        }
      }

      await bookingCollection.updateOne(
        {
          _id: booking._id,
          "refund.attempt": attempt,
          "refund.status": "pending",
          stripePaymentIntentId: booking.stripePaymentIntentId,
        },
        { $set: setFields },
      );
      const updatedBooking = await bookingCollection.findOne({
        _id: booking._id,
      });
      if (!updatedBooking || updatedBooking.refund?.attempt !== attempt) {
        throw new ApiError(409, "Refund attempt was superseded");
      }
      if (
        updatedBooking.refund?.status === "failed" ||
        updatedBooking.paymentStatus === "partially_refunded"
      ) {
        throw new ApiError(502, "Stripe refund requires administrative review");
      }
      return updatedBooking;
    };

    app.post(
      "/api/v1/payments/webhook",
      express.raw({ type: "application/json" }),
      async (req, res) => {
        console.info("[Stripe webhook] Request received");

        const webhookSecret = (process.env.STRIPE_WEBHOOK_SECRET || "").trim();
        if (!webhookSecret) {
          console.error("Stripe webhook secret is not configured");
          return res.status(500).json({ received: false });
        }

        if (!Buffer.isBuffer(req.body)) {
          console.error("[Stripe webhook] Raw request body is unavailable");
          return res.status(500).json({ received: false });
        }

        let event;
        try {
          event = stripe.webhooks.constructEvent(
            req.body,
            req.headers["stripe-signature"],
            webhookSecret,
          );
        } catch (error) {
          console.error(
            "[Stripe webhook] Signature verification failed:",
            error.message,
          );
          return res.status(400).send("Invalid webhook signature");
        }

        console.info("[Stripe webhook] Signature verified", {
          eventId: event.id,
          eventType: event.type,
        });

        const checkoutEvents = new Set([
          "checkout.session.completed",
          "checkout.session.async_payment_succeeded",
          "checkout.session.async_payment_failed",
          "checkout.session.expired",
        ]);
        const refundEvents = new Set([
          "refund.created",
          "refund.updated",
          "refund.failed",
          "charge.refunded",
        ]);

        if (!checkoutEvents.has(event.type) && !refundEvents.has(event.type)) {
          return res.status(200).json({ received: true });
        }

        try {
          if (checkoutEvents.has(event.type)) {
            const eventSession = event.data.object;
            if (!eventSession?.id) {
              console.error("[Stripe webhook] Event has no session ID", {
                eventId: event.id,
                eventType: event.type,
              });
              return res.status(500).json({ received: false });
            }

            const session = await stripe.checkout.sessions.retrieve(
              eventSession.id,
            );
            const bookingId = session.metadata?.bookingId;
            if (!ObjectId.isValid(bookingId)) {
              console.error("[Stripe webhook] Invalid booking metadata", {
                eventId: event.id,
                sessionId: session.id,
                bookingId: bookingId || null,
              });
              return res.status(500).json({ received: false });
            }

            const booking = await bookingCollection.findOne({
              _id: new ObjectId(bookingId),
            });
            console.info("[Stripe webhook] Session and booking lookup", {
              eventId: event.id,
              eventType: event.type,
              sessionId: session.id,
              bookingId,
              found: Boolean(booking),
              paymentStatus: session.payment_status || null,
            });

            if (!booking) {
              return res.status(500).json({ received: false });
            }

            if (booking.stripeSessionId !== session.id) {
              if (booking.stripeSessionId) {
                console.warn("[Stripe webhook] Ignoring stale session", {
                  eventId: event.id,
                  sessionId: session.id,
                  bookingId,
                });
                return res.status(200).json({ received: true, ignored: true });
              }
              return res.status(500).json({ received: false });
            }

            if (!checkoutSessionMatchesBooking(booking, session)) {
              console.error("[Stripe webhook] Session verification failed", {
                eventId: event.id,
                sessionId: session.id,
                bookingId,
                amount: session.amount_total,
                currency: session.currency,
              });
              return res.status(500).json({ received: false });
            }

            if (
              Array.isArray(booking.stripeEventIds) &&
              booking.stripeEventIds.includes(event.id)
            ) {
              return res.status(200).json({ received: true, duplicate: true });
            }

            const isSuccessEvent =
              event.type === "checkout.session.completed" ||
              event.type === "checkout.session.async_payment_succeeded";
            if (isSuccessEvent && session.payment_status === "paid") {
              if (session.status !== "complete") {
                return res.status(500).json({ received: false });
              }

              const updatedBooking = await syncVerifiedPayment(
                booking,
                session,
                event.id,
              );
              console.info("[Stripe webhook] Payment synchronization result", {
                eventId: event.id,
                sessionId: session.id,
                bookingId,
                status: updatedBooking?.status || null,
                paymentStatus: updatedBooking?.paymentStatus || null,
                paymentReviewStatus:
                  updatedBooking?.paymentReviewStatus || null,
              });

              if (updatedBooking?.paymentStatus !== "paid") {
                return res.status(409).json({ received: false });
              }
              return res.status(200).json({ received: true });
            }

            if (
              event.type === "checkout.session.async_payment_succeeded" &&
              session.payment_status !== "paid"
            ) {
              return res.status(500).json({ received: false });
            }

            if (
              event.type === "checkout.session.async_payment_failed" &&
              session.payment_status === "paid"
            ) {
              return res.status(200).json({ received: true, ignored: true });
            }

            const expiredEvent =
              event.type === "checkout.session.expired" &&
              session.status === "expired";
            const failedEvent =
              event.type === "checkout.session.async_payment_failed";
            if (event.type === "checkout.session.expired" && !expiredEvent) {
              return res.status(500).json({ received: false });
            }

            if (expiredEvent || failedEvent) {
              const now = new Date();
              const result = await bookingCollection.updateOne(
                {
                  _id: booking._id,
                  customerId: booking.customerId,
                  stripeSessionId: session.id,
                  status: "pending_payment",
                  paymentStatus: "unpaid",
                  stripeEventIds: { $ne: event.id },
                },
                {
                  $set: {
                    status: "expired",
                    paymentStatus: failedEvent ? "failed" : "unpaid",
                    holdExpiresAt: now,
                    updatedAt: now,
                  },
                  $addToSet: { stripeEventIds: event.id },
                },
              );

              if (result.matchedCount !== 1) {
                const current = await bookingCollection.findOne(
                  { _id: booking._id },
                  { projection: { status: 1, paymentStatus: 1 } },
                );
                if (
                  current?.paymentStatus === "paid" ||
                  current?.status === "expired"
                ) {
                  return res
                    .status(200)
                    .json({ received: true, ignored: true });
                }
                return res.status(409).json({ received: false });
              }
            } else if (event.type === "checkout.session.completed") {
              await bookingCollection.updateOne(
                {
                  _id: booking._id,
                  status: "pending_payment",
                  paymentStatus: "unpaid",
                  stripeEventIds: { $ne: event.id },
                },
                {
                  $set: { updatedAt: new Date() },
                  $addToSet: { stripeEventIds: event.id },
                },
              );
            }

            return res.status(200).json({ received: true });
          }

          const eventObject = event.data.object;
          let booking;
          let refundInfo;

          if (event.type === "charge.refunded") {
            const paymentIntentId =
              typeof eventObject.payment_intent === "string"
                ? eventObject.payment_intent
                : eventObject.payment_intent?.id;
            booking = paymentIntentId
              ? await bookingCollection.findOne({
                  stripePaymentIntentId: paymentIntentId,
                })
              : null;
            refundInfo = {
              id: eventObject.refunds?.data?.[0]?.id || null,
              amount: eventObject.amount_refunded,
              currency: eventObject.currency,
              status: "succeeded",
              paymentIntentId,
              metadata: {},
            };
          } else {
            const paymentIntentId =
              typeof eventObject.payment_intent === "string"
                ? eventObject.payment_intent
                : eventObject.payment_intent?.id;
            const bookingId = eventObject.metadata?.bookingId;
            booking = ObjectId.isValid(bookingId)
              ? await bookingCollection.findOne({
                  _id: new ObjectId(bookingId),
                  stripePaymentIntentId: paymentIntentId,
                })
              : eventObject.id
                ? await bookingCollection.findOne({
                    "refund.stripeRefundId": eventObject.id,
                  })
                : null;
            refundInfo = {
              id: eventObject.id,
              amount: eventObject.amount,
              currency: eventObject.currency,
              status:
                event.type === "refund.failed" ? "failed" : eventObject.status,
              failureReason: eventObject.failure_reason || null,
              paymentIntentId,
              metadata: eventObject.metadata || {},
              created: eventObject.created,
            };
          }

          if (!booking || !refundInfo.paymentIntentId) {
            console.error("[Stripe webhook] Refund could not be matched", {
              eventId: event.id,
              eventType: event.type,
              refundId: refundInfo.id,
            });
            return res.status(500).json({ received: false });
          }

          if (
            Array.isArray(booking.stripeEventIds) &&
            booking.stripeEventIds.includes(event.id)
          ) {
            return res.status(200).json({ received: true, duplicate: true });
          }

          const refundAttempt = Number(refundInfo.metadata.attempt);
          if (
            Number.isFinite(refundAttempt) &&
            Number(booking.refund?.attempt || 0) > refundAttempt
          ) {
            return res.status(200).json({ received: true, ignored: true });
          }

          const amountMinor = Number(refundInfo.amount);
          const bookingAmountMinor = toStripeMinorUnits(booking.totalAmount);
          const currencyMatches =
            typeof booking.currency === "string" &&
            refundInfo.currency?.toUpperCase() ===
              booking.currency.toUpperCase();
          if (
            !Number.isSafeInteger(amountMinor) ||
            amountMinor < 0 ||
            bookingAmountMinor === null ||
            amountMinor > bookingAmountMinor ||
            !currencyMatches
          ) {
            console.error("[Stripe webhook] Refund amount/currency mismatch", {
              eventId: event.id,
              refundId: refundInfo.id,
              bookingId: booking._id.toString(),
            });
            return res.status(500).json({ received: false });
          }

          const stripeRefundStatus =
            refundInfo.status === "succeeded"
              ? "succeeded"
              : refundInfo.status === "pending"
                ? "pending"
                : "failed";
          const fullRefund = amountMinor >= bookingAmountMinor;
          const previousRefundAmount = toStripeMinorUnits(
            booking.refund?.amount,
          );
          if (
            stripeRefundStatus === "succeeded" &&
            (booking.paymentStatus === "refunded" ||
              (booking.paymentStatus === "partially_refunded" &&
                previousRefundAmount !== null &&
                amountMinor < previousRefundAmount)) &&
            !fullRefund
          ) {
            return res.status(200).json({ received: true, ignored: true });
          }
          const now = new Date();
          const refundSet = {
            "refund.stripeRefundId":
              refundInfo.id || booking.refund?.stripeRefundId || null,
            "refund.amount": amountMinor / 100,
            "refund.currency": booking.currency,
            "refund.status": stripeRefundStatus,
            "refund.reason":
              refundInfo.metadata.reason ||
              booking.refund?.reason ||
              "owner_rejected",
            "refund.requestedAt":
              booking.refund?.requestedAt ||
              (refundInfo.created ? new Date(refundInfo.created * 1000) : now),
            "refund.completedAt":
              stripeRefundStatus === "succeeded" ? now : null,
            "refund.failureReason":
              stripeRefundStatus === "failed"
                ? refundInfo.failureReason || "Stripe reported a failed refund"
                : null,
            "refund.attempt": Number.isFinite(refundAttempt)
              ? refundAttempt
              : booking.refund?.attempt || 1,
            updatedAt: now,
          };
          if (stripeRefundStatus === "succeeded") {
            refundSet.paymentStatus = fullRefund
              ? "refunded"
              : "partially_refunded";
            if (fullRefund && booking.paymentReviewStatus) {
              refundSet.paymentReviewStatus = "resolved";
            }
          }

          const updateFilter = {
            _id: booking._id,
            stripePaymentIntentId: refundInfo.paymentIntentId,
            stripeEventIds: { $ne: event.id },
          };
          if (
            Number.isFinite(refundAttempt) &&
            booking.refund?.attempt !== undefined
          ) {
            updateFilter["refund.attempt"] = refundAttempt;
          }
          if (stripeRefundStatus !== "succeeded") {
            updateFilter["refund.status"] = { $ne: "succeeded" };
            updateFilter.paymentStatus = { $ne: "refunded" };
          }

          const updateResult = await bookingCollection.updateOne(updateFilter, {
            $set: refundSet,
            $addToSet: { stripeEventIds: event.id },
          });
          if (updateResult.matchedCount !== 1) {
            const current = await bookingCollection.findOne(
              { _id: booking._id },
              { projection: { "refund.status": 1, paymentStatus: 1 } },
            );
            if (
              current?.refund?.status === "succeeded" ||
              current?.paymentStatus === "refunded"
            ) {
              return res.status(200).json({ received: true, ignored: true });
            }
            return res.status(409).json({ received: false });
          }

          console.info("[Stripe webhook] Refund synchronized", {
            eventId: event.id,
            eventType: event.type,
            bookingId: booking._id.toString(),
            refundId: refundInfo.id,
            refundStatus: stripeRefundStatus,
          });
          return res.status(200).json({ received: true });
        } catch (error) {
          console.error("[Stripe webhook] Processing failed:", error.message);
          return res.status(500).json({ received: false });
        }
      },
    );

    app.use(express.json({ limit: "1mb" }));

    // ------------------------------Vehicle  api---------------------------------------------------

    app.post(
      "/api/v1/vehicles",
      requireAuth,
      requireRole("owner", "admin"),
      async (req, res) => {
        try {
          const result = vehicleSchema.safeParse(req.body);

          if (!result.success) {
            return res.status(400).json({
              success: false,
              message: "Validation failed",
              errors: result.error.issues.map((issue) => ({
                field: issue.path.join("."),
                message: issue.message,
              })),
            });
          }

          const vehicleData = result.data;

          const newVehicle = {
            ...vehicleData,
            ownerId: req.user.sub,
            status: "approved",
            availability: "available",
            createdAt: new Date(),
            updatedAt: new Date(),
          };

          const resultInsert = await vehicleCollection.insertOne(newVehicle);

          return res.status(201).json({
            success: true,
            message: "Vehicle added successfully",
            data: {
              _id: resultInsert.insertedId,
              ...newVehicle,
            },
          });
        } catch (error) {
          console.error("Add vehicle error:", error);

          return res.status(500).json({
            success: false,
            message: "Failed to add vehicle",
          });
        }
      },
    );

    app.patch(
      "/api/v1/vehicles/:id",
      requireAuth,
      requireRole("owner", "admin"),
      async (req, res) => {
        try {
          const { id } = req.params;

          if (!ObjectId.isValid(id)) {
            return res.status(400).json({
              success: false,
              message: "Invalid vehicle ID",
            });
          }

          const filter = {
            _id: new ObjectId(id),
          };

          // Owner can update only their own vehicle
          if (req.user.role === "owner") {
            filter.ownerId = req.user.sub;
          }

          const vehicle = await vehicleCollection.findOne(filter);

          if (!vehicle) {
            return res.status(404).json({
              success: false,
              message: "Vehicle not found or you do not have permission",
            });
          }

          if (
            !req.body ||
            typeof req.body !== "object" ||
            Array.isArray(req.body)
          ) {
            return res.status(400).json({
              success: false,
              message: "Vehicle updates must be a JSON object",
            });
          }

          const editableFields = [
            "vehicleType",
            "brand",
            "model",
            "year",
            "description",
            "images",
            "fuelType",
            "transmission",
            "seatingCapacity",
            "engineCapacity",
            "pricePerDay",
            "location",
            "withDriver",
            "registrationNumber",
          ];
          const mergedVehicle = {};
          for (const field of editableFields) {
            if (Object.prototype.hasOwnProperty.call(vehicle, field)) {
              mergedVehicle[field] = vehicle[field];
            }
            if (Object.prototype.hasOwnProperty.call(req.body, field)) {
              mergedVehicle[field] = req.body[field];
            }
          }
          if (
            req.body.location &&
            typeof req.body.location === "object" &&
            !Array.isArray(req.body.location)
          ) {
            mergedVehicle.location = {
              ...(vehicle.location || {}),
              ...req.body.location,
            };
          }

          const result = vehicleSchema.safeParse(mergedVehicle);
          if (!result.success) {
            return res.status(400).json({
              success: false,
              message: "Validation failed",
              errors: result.error.issues.map((issue) => ({
                field: issue.path.join("."),
                message: issue.message,
              })),
            });
          }

          const updatedData = {
            ...result.data,
            status: "approved",
            updatedAt: new Date(),
          };
          const unsetData = {};
          if (result.data.vehicleType === "car") {
            delete updatedData.engineCapacity;
            unsetData.engineCapacity = "";
          } else {
            delete updatedData.seatingCapacity;
            unsetData.seatingCapacity = "";
          }
          if (!result.data.registrationNumber?.trim()) {
            delete updatedData.registrationNumber;
            unsetData.registrationNumber = "";
          }

          const update = { $set: updatedData };
          if (Object.keys(unsetData).length) {
            update.$unset = unsetData;
          }
          const updateResult = await vehicleCollection.updateOne(filter, update);

          if (updateResult.matchedCount === 0) {
            return res.status(404).json({
              success: false,
              message: "Vehicle not found",
            });
          }

          const updatedVehicle = await vehicleCollection.findOne(filter);

          return res.status(200).json({
            success: true,
            message: "Vehicle updated successfully",
            data: updatedVehicle,
          });
        } catch (error) {
          console.error("Update vehicle error:", error);

          return res.status(500).json({
            success: false,
            message: "Failed to update vehicle",
          });
        }
      },
    );
    app.delete(
  "/api/v1/vehicles/:id",
  requireAuth,
  requireRole("owner", "admin"),
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid vehicle ID",
        });
      }

      const filter = {
        _id: new ObjectId(id),
      };

      // Owner can delete only their own vehicle
      if (req.user.role === "owner") {
        filter.ownerId = req.user.sub;
      }

      const vehicle = await vehicleCollection.findOne(filter);

      if (!vehicle) {
        return res.status(404).json({
          success: false,
          message: "Vehicle not found or you do not have permission",
        });
      }

      // Prevent deletion if active bookings exist
      const activeBooking = await bookingCollection.findOne({
        vehicleId: new ObjectId(id),
        $or: [
          {
            status: { $in: ["pending_owner_approval", "confirmed"] },
          },
          {
            status: "pending_payment",
            holdExpiresAt: { $gt: new Date() },
          },
          {
            paymentStatus: { $in: ["paid", "partially_refunded"] },
            $or: [
              { paymentReviewStatus: { $in: ["refund_pending", "refund_required", "refund_amount_mismatch"] } },
              { "refund.status": { $in: ["pending", "failed"] } },
            ],
          },
        ],
      });

      if (activeBooking) {
        return res.status(409).json({
          success: false,
          message: "Vehicle cannot be deleted because it has active bookings",
        });
      }

      const deleteSession = client.startSession();
      let deleteResult;
      try {
        await deleteSession.withTransaction(async () => {
          const lock = await vehicleCollection.updateOne(
            filter,
            {
              $inc: { bookingVersion: 1 },
              $set: { updatedAt: new Date() },
            },
            { session: deleteSession },
          );
          if (lock.matchedCount !== 1) {
            throw new ApiError(404, "Vehicle not found");
          }

          const stillBlocked = await bookingCollection.findOne(
            {
              vehicleId: new ObjectId(id),
              $or: [
                {
                  status: { $in: ["pending_owner_approval", "confirmed"] },
                },
                {
                  status: "pending_payment",
                  holdExpiresAt: { $gt: new Date() },
                },
                {
                  paymentStatus: { $in: ["paid", "partially_refunded"] },
                  $or: [
                    {
                      paymentReviewStatus: {
                        $in: [
                          "refund_pending",
                          "refund_required",
                          "refund_amount_mismatch",
                        ],
                      },
                    },
                    { "refund.status": { $in: ["pending", "failed"] } },
                  ],
                },
              ],
            },
            { session: deleteSession, projection: { _id: 1 } },
          );
          if (stillBlocked) {
            throw new ApiError(
              409,
              "Vehicle cannot be deleted while active bookings or unresolved payment/refund obligations exist",
            );
          }

          deleteResult = await vehicleCollection.deleteOne(filter, {
            session: deleteSession,
          });
        });
      } finally {
        await deleteSession.endSession();
      }

      if (deleteResult.deletedCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Vehicle not found",
        });
      }

      return res.status(200).json({
        success: true,
        message: "Vehicle deleted successfully",
      });
    } catch (error) {
      if (error.statusCode) {
        return res.status(error.statusCode).json({
          success: false,
          message: error.message,
        });
      }
      console.error("Delete vehicle error:", error);

      return res.status(500).json({
        success: false,
        message: "Failed to delete vehicle",
      });
    }
  },
    );
    // Escape special regex characters
    const escapeRegex = (value) => {
      return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    };

    app.get("/api/v1/vehicles", async (req, res, next) => {
      try {
        const {
          page = "1",
          limit = "9",
          search,
          vehicleType,
          brand,
          fuelType,
          transmission,
          city,
          area,
          minPrice,
          maxPrice,
          withDriver,
          sortBy = "createdAt",
          sortOrder = "desc",
        } = req.query;

        // Pagination validation
        const currentPage = Math.max(1, Number.parseInt(page, 10) || 1);
        const pageLimit = Math.min(
          50,
          Math.max(1, Number.parseInt(limit, 10) || 12),
        );

        const skip = (currentPage - 1) * pageLimit;

        // Only allow these fields for sorting
        const allowedSortFields = ["pricePerDay", "year", "createdAt"];

        const sortField = allowedSortFields.includes(sortBy)
          ? sortBy
          : "createdAt";

        const sortDirection = sortOrder === "asc" ? 1 : -1;

        // Public users can only see approved vehicles
        const filter = {
          status: "approved",
        };

        if (typeof vehicleType === "string" && ["car", "bike"].includes(vehicleType)) {
          filter.vehicleType = vehicleType;
        }

        if (typeof brand === "string" && brand.trim()) {
          filter.brand = {
            $regex: `^${escapeRegex(brand.trim())}$`,
            $options: "i",
          };
        }

        const allowedFuelTypes = ["petrol", "diesel", "hybrid", "electric"];
        if (typeof fuelType === "string" && allowedFuelTypes.includes(fuelType)) {
          filter.fuelType = fuelType;
        }

        const allowedTransmissions = ["automatic", "manual"];
        if (typeof transmission === "string" && allowedTransmissions.includes(transmission)) {
          filter.transmission = transmission;
        }

        if (typeof city === "string" && city.trim()) {
          filter["location.city"] = {
            $regex: escapeRegex(city.trim()),
            $options: "i",
          };
        }

        if (typeof area === "string" && area.trim()) {
          filter["location.area"] = {
            $regex: escapeRegex(area.trim()),
            $options: "i",
          };
        }

        // Price range
        const priceFilter = {};

        if (minPrice !== undefined && minPrice !== "") {
          const min = Number(minPrice);
          if (!Number.isFinite(min) || min < 0) {
            return res.status(400).json({
              success: false,
              message: "Invalid minimum price",
            });
          }
          priceFilter.$gte = min;
        }

        if (maxPrice !== undefined && maxPrice !== "") {
          const max = Number(maxPrice);
          if (!Number.isFinite(max) || max < 0) {
            return res.status(400).json({
              success: false,
              message: "Invalid maximum price",
            });
          }
          priceFilter.$lte = max;
        }

        if (
          priceFilter.$gte !== undefined &&
          priceFilter.$lte !== undefined &&
          priceFilter.$gte > priceFilter.$lte
        ) {
          return res.status(400).json({
            success: false,
            message: "Minimum price cannot exceed maximum price",
          });
        }

        if (Object.keys(priceFilter).length > 0) {
          filter.pricePerDay = priceFilter;
        }

        // Driver availability
        if (withDriver === "true") {
          filter.withDriver = true;
        } else if (withDriver === "false") {
          filter.withDriver = false;
        }

        // Search across brand, model and description
        if (typeof search === "string" && search.trim()) {
          const searchRegex = {
            $regex: escapeRegex(search.trim()),
            $options: "i",
          };

          filter.$or = [
            { brand: searchRegex },
            { model: searchRegex },
            { description: searchRegex },
          ];
        }

        const sort = {
          [sortField]: sortDirection,
        };

        // Never expose private or internal fields
        const projection = {
          registrationNumber: 0,
          ownerId: 0,
        };

        const [vehicles, totalVehicles] = await Promise.all([
          vehicleCollection
            .find(filter, { projection })
            .sort(sort)
            .skip(skip)
            .limit(pageLimit)
            .toArray(),

          vehicleCollection.countDocuments(filter),
        ]);

        const totalPages = Math.ceil(totalVehicles / pageLimit);

        return res.status(200).json({
          success: true,
          message: "Vehicles fetched successfully",
          data: vehicles,
          pagination: {
            currentPage,
            limit: pageLimit,
            totalVehicles,
            totalPages,
            hasNextPage: currentPage < totalPages,
            hasPrevPage: currentPage > 1,
          },
        });
      } catch (error) {
        next(error);
      }
    });

    app.get(
      "/api/v1/vehicles/my-vehicles",
      requireAuth,
      requireRole("owner", "admin"),
      async (req, res, next) => {
        try {
          const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
          const limit = Math.min(
            50,
            Math.max(1, Number.parseInt(req.query.limit, 10) || 10),
          );
          const filter = {};
          if (req.user.role === "owner") {
            filter.ownerId = req.user.sub;
          }
          if (
            req.query.status &&
            ["approved", "pending", "rejected"].includes(req.query.status)
          ) {
            filter.status = req.query.status;
          }

          const projection = {
            registrationNumber: 0,
            ownerId: 0,
          };
          const [vehicles, total] = await Promise.all([
            vehicleCollection
              .find(filter, { projection })
              .sort({ createdAt: -1, _id: -1 })
              .skip((page - 1) * limit)
              .limit(limit)
              .toArray(),
            vehicleCollection.countDocuments(filter),
          ]);

          return res.status(200).json({
            success: true,
            message: "My vehicles retrieved successfully",
            data: {
              vehicles,
              pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit),
              },
            },
          });
        } catch (error) {
          next(error);
        }
      },
    );

    app.get(
      "/api/v1/owner/dashboard",
      requireAuth,
      requireRole("owner"),
      async (req, res) => {
        try {
          const ownerVehicleIds = await vehicleCollection
            .find(
              { ownerId: req.user.sub },
              { projection: { _id: 1 } },
            )
            .map((vehicle) => vehicle._id)
            .toArray();

          const now = new Date();
          const firstMonth = new Date(
            Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 5, 1),
          );
          const nextMonth = new Date(
            Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1),
          );

          const monthlyPerformance = Array.from({ length: 6 }, (_, index) => {
            const date = new Date(
              Date.UTC(
                firstMonth.getUTCFullYear(),
                firstMonth.getUTCMonth() + index,
                1,
              ),
            );
            const year = date.getUTCFullYear();
            const monthNumber = date.getUTCMonth() + 1;
            const monthName = date.toLocaleString("en-US", {
              month: "short",
              timeZone: "UTC",
            });
            return {
              key: `${year}-${String(monthNumber).padStart(2, "0")}`,
              month: `${monthName} '${String(year).slice(-2)}`,
              year,
              monthNumber,
              bookings: 0,
              earnings: 0,
            };
          });

          let summary = {
            totalBookings: 0,
            pendingBookings: 0,
            totalEarnings: 0,
            grossEarnings: 0,
          };

          if (ownerVehicleIds.length > 0) {
            const refundedAmount = {
              $cond: [
                { $eq: ["$refund.status", "succeeded"] },
                { $ifNull: ["$refund.amount", 0] },
                0,
              ],
            };
            const grossAmount = { $ifNull: ["$totalAmount", 0] };
            const netAmount = { $subtract: [grossAmount, refundedAmount] };
            const successfulPayment = {
              $in: [
                "$paymentStatus",
                ["paid", "partially_refunded", "refunded"],
              ],
            };
            const earningPayment = {
              $in: ["$paymentStatus", ["paid", "partially_refunded"]],
            };
            const safeNetAmount = {
              $cond: [{ $gt: [netAmount, 0] }, netAmount, 0],
            };

            const [aggregation] = await bookingCollection
              .aggregate([
                { $match: { vehicleId: { $in: ownerVehicleIds } } },
                {
                  $facet: {
                    summary: [
                      {
                        $group: {
                          _id: null,
                          totalBookings: { $sum: 1 },
                          pendingBookings: {
                            $sum: {
                              $cond: [
                                {
                                  $and: [
                                    {
                                      $eq: [
                                        "$status",
                                        "pending_owner_approval",
                                      ],
                                    },
                                    { $eq: ["$paymentStatus", "paid"] },
                                  ],
                                },
                                1,
                                0,
                              ],
                            },
                          },
                          grossEarnings: {
                            $sum: {
                              $cond: [successfulPayment, grossAmount, 0],
                            },
                          },
                          totalEarnings: {
                            $sum: {
                              $cond: [
                                earningPayment,
                                safeNetAmount,
                                0,
                              ],
                            },
                          },
                        },
                      },
                    ],
                    monthlyBookings: [
                      {
                        $match: {
                          createdAt: { $gte: firstMonth, $lt: nextMonth },
                        },
                      },
                      {
                        $group: {
                          _id: {
                            year: { $year: "$createdAt" },
                            month: { $month: "$createdAt" },
                          },
                          bookings: { $sum: 1 },
                        },
                      },
                    ],
                    monthlyEarnings: [
                      {
                        $match: {
                          paidAt: { $gte: firstMonth, $lt: nextMonth },
                          paymentStatus: {
                            $in: ["paid", "partially_refunded"],
                          },
                        },
                      },
                      {
                        $group: {
                          _id: {
                            year: { $year: "$paidAt" },
                            month: { $month: "$paidAt" },
                          },
                          earnings: {
                            $sum: safeNetAmount,
                          },
                        },
                      },
                    ],
                  },
                },
              ])
              .toArray();

            summary = aggregation?.summary?.[0] || summary;
            const monthMap = new Map(
              monthlyPerformance.map((month) => [month.key, month]),
            );
            for (const item of aggregation?.monthlyBookings || []) {
              const key = `${item._id.year}-${String(item._id.month).padStart(2, "0")}`;
              const month = monthMap.get(key);
              if (month) month.bookings = item.bookings;
            }
            for (const item of aggregation?.monthlyEarnings || []) {
              const key = `${item._id.year}-${String(item._id.month).padStart(2, "0")}`;
              const month = monthMap.get(key);
              if (month) month.earnings = item.earnings;
            }
          }

          return res.status(200).json({
            success: true,
            data: {
              metrics: {
                totalVehicles: ownerVehicleIds.length,
                totalBookings: summary.totalBookings,
                pendingBookings: summary.pendingBookings,
                totalEarnings: summary.totalEarnings,
                grossEarnings: summary.grossEarnings,
              },
              monthlyPerformance: monthlyPerformance.map(
                ({ key, month, bookings, earnings }) => ({
                  key,
                  month,
                  bookings,
                  earnings,
                }),
              ),
            },
          });
        } catch (error) {
          console.error("Owner dashboard aggregation failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to load owner dashboard data",
          });
        }
      },
    );

    app.get(
      "/api/v1/customer/dashboard",
      requireAuth,
      requireRole("customer"),
      async (req, res) => {
        try {
          const now = new Date();
          const today = now.toISOString().slice(0, 10);
          const firstMonth = new Date(
            Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 5, 1),
          );
          const nextMonth = new Date(
            Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1),
          );
          const monthlyPerformance = Array.from({ length: 6 }, (_, index) => {
            const date = new Date(
              Date.UTC(
                firstMonth.getUTCFullYear(),
                firstMonth.getUTCMonth() + index,
                1,
              ),
            );
            const year = date.getUTCFullYear();
            return {
              key: `${year}-${String(date.getUTCMonth() + 1).padStart(2, "0")}`,
              month: `${date.toLocaleString("en-US", {
                month: "short",
                timeZone: "UTC",
              })} '${String(year).slice(-2)}`,
              bookings: 0,
              spending: 0,
            };
          });
          const refundedAmount = {
            $cond: [
              { $eq: ["$refund.status", "succeeded"] },
              { $ifNull: ["$refund.amount", 0] },
              0,
            ],
          };
          const netAmount = {
            $subtract: [{ $ifNull: ["$totalAmount", 0] }, refundedAmount],
          };
          const safeNetAmount = {
            $cond: [{ $gt: [netAmount, 0] }, netAmount, 0],
          };
          const [aggregation] = await bookingCollection
            .aggregate([
              { $match: { customerId: req.user.sub } },
              {
                $facet: {
                  metrics: [
                    {
                      $group: {
                        _id: null,
                        totalBookings: { $sum: 1 },
                        activeBookings: {
                          $sum: {
                            $cond: [
                              {
                                $and: [
                                  { $eq: ["$status", "confirmed"] },
                                  { $eq: ["$paymentStatus", "paid"] },
                                  { $gt: ["$endDate", today] },
                                ],
                              },
                              1,
                              0,
                            ],
                          },
                        },
                        completedBookings: {
                          $sum: {
                            $cond: [{ $eq: ["$status", "completed"] }, 1, 0],
                          },
                        },
                      },
                    },
                  ],
                  monthlyBookings: [
                    {
                      $match: {
                        createdAt: { $gte: firstMonth, $lt: nextMonth },
                      },
                    },
                    {
                      $group: {
                        _id: {
                          year: { $year: "$createdAt" },
                          month: { $month: "$createdAt" },
                        },
                        bookings: { $sum: 1 },
                      },
                    },
                  ],
                  monthlySpending: [
                    {
                      $match: {
                        paidAt: { $gte: firstMonth, $lt: nextMonth },
                        paymentStatus: {
                          $in: ["paid", "partially_refunded"],
                        },
                      },
                    },
                    {
                      $group: {
                        _id: {
                          year: { $year: "$paidAt" },
                          month: { $month: "$paidAt" },
                        },
                        spending: { $sum: safeNetAmount },
                      },
                    },
                  ],
                },
              },
            ])
            .toArray();
          const metrics = aggregation?.metrics?.[0] || {
            totalBookings: 0,
            activeBookings: 0,
            completedBookings: 0,
          };
          const monthMap = new Map(
            monthlyPerformance.map((month) => [month.key, month]),
          );
          for (const item of aggregation?.monthlyBookings || []) {
            const key = `${item._id.year}-${String(item._id.month).padStart(2, "0")}`;
            const month = monthMap.get(key);
            if (month) month.bookings = item.bookings;
          }
          for (const item of aggregation?.monthlySpending || []) {
            const key = `${item._id.year}-${String(item._id.month).padStart(2, "0")}`;
            const month = monthMap.get(key);
            if (month) month.spending = item.spending;
          }

          return res.status(200).json({
            success: true,
            data: {
              metrics: {
                totalBookings: metrics.totalBookings,
                activeBookings: metrics.activeBookings,
                completedBookings: metrics.completedBookings,
              },
              monthlyPerformance,
            },
          });
        } catch (error) {
          console.error("Customer dashboard aggregation failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to load customer dashboard data",
          });
        }
      },
    );

    app.get(
      "/api/v1/admin/dashboard",
      requireAuth,
      requireRole("admin"),
      async (req, res) => {
        try {
          const now = new Date();
          const firstMonth = new Date(
            Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 5, 1),
          );
          const nextMonth = new Date(
            Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1),
          );
          const monthlyPerformance = Array.from({ length: 6 }, (_, index) => {
            const date = new Date(
              Date.UTC(
                firstMonth.getUTCFullYear(),
                firstMonth.getUTCMonth() + index,
                1,
              ),
            );
            const year = date.getUTCFullYear();
            return {
              key: `${year}-${String(date.getUTCMonth() + 1).padStart(2, "0")}`,
              month: `${date.toLocaleString("en-US", {
                month: "short",
                timeZone: "UTC",
              })} '${String(year).slice(-2)}`,
              bookings: 0,
              revenue: 0,
            };
          });
          const netRevenue = {
            $cond: [
              { $eq: ["$paymentStatus", "refunded"] },
              0,
              {
                $cond: [
                  {
                    $gt: [
                      {
                        $subtract: [
                          { $ifNull: ["$totalAmount", 0] },
                          {
                            $cond: [
                              { $eq: ["$refund.status", "succeeded"] },
                              { $ifNull: ["$refund.amount", 0] },
                              0,
                            ],
                          },
                        ],
                      },
                      0,
                    ],
                  },
                  {
                    $subtract: [
                      { $ifNull: ["$totalAmount", 0] },
                      {
                        $cond: [
                          { $eq: ["$refund.status", "succeeded"] },
                          { $ifNull: ["$refund.amount", 0] },
                          0,
                        ],
                      },
                    ],
                  },
                  0,
                ],
              },
            ],
          };

          const [userOverview, vehicleOverview, bookingOverview] =
            await Promise.all([
              userCollection
                .aggregate([
                  {
                    $group: {
                      _id: null,
                      totalUsers: { $sum: 1 },
                      customers: {
                        $sum: {
                          $cond: [{ $eq: ["$role", "customer"] }, 1, 0],
                        },
                      },
                      owners: {
                        $sum: {
                          $cond: [{ $eq: ["$role", "owner"] }, 1, 0],
                        },
                      },
                      admins: {
                        $sum: {
                          $cond: [{ $eq: ["$role", "admin"] }, 1, 0],
                        },
                      },
                    },
                  },
                ])
                .toArray(),
              vehicleCollection
                .aggregate([
                  {
                    $group: {
                      _id: null,
                      totalVehicles: { $sum: 1 },
                      cars: {
                        $sum: {
                          $cond: [{ $eq: ["$vehicleType", "car"] }, 1, 0],
                        },
                      },
                      bikes: {
                        $sum: {
                          $cond: [{ $eq: ["$vehicleType", "bike"] }, 1, 0],
                        },
                      },
                      approvedVehicles: {
                        $sum: {
                          $cond: [{ $eq: ["$status", "approved"] }, 1, 0],
                        },
                      },
                      pendingVehicles: {
                        $sum: {
                          $cond: [{ $eq: ["$status", "pending"] }, 1, 0],
                        },
                      },
                      rejectedVehicles: {
                        $sum: {
                          $cond: [{ $eq: ["$status", "rejected"] }, 1, 0],
                        },
                      },
                    },
                  },
                ])
                .toArray(),
              bookingCollection
                .aggregate([
                  {
                    $facet: {
                      metrics: [
                        {
                          $group: {
                            _id: null,
                            totalBookings: { $sum: 1 },
                            pendingPaymentBookings: {
                              $sum: {
                                $cond: [
                                  { $eq: ["$status", "pending_payment"] },
                                  1,
                                  0,
                                ],
                              },
                            },
                            pendingBookings: {
                              $sum: {
                                $cond: [
                                  {
                                    $eq: [
                                      "$status",
                                      "pending_owner_approval",
                                    ],
                                  },
                                  1,
                                  0,
                                ],
                              },
                            },
                            confirmedBookings: {
                              $sum: {
                                $cond: [{ $eq: ["$status", "confirmed"] }, 1, 0],
                              },
                            },
                            completedBookings: {
                              $sum: {
                                $cond: [{ $eq: ["$status", "completed"] }, 1, 0],
                              },
                            },
                            rejectedBookings: {
                              $sum: {
                                $cond: [{ $eq: ["$status", "rejected"] }, 1, 0],
                              },
                            },
                            expiredBookings: {
                              $sum: {
                                $cond: [{ $eq: ["$status", "expired"] }, 1, 0],
                              },
                            },
                          },
                        },
                      ],
                      monthlyBookings: [
                        {
                          $match: {
                            createdAt: { $gte: firstMonth, $lt: nextMonth },
                          },
                        },
                        {
                          $group: {
                            _id: {
                              year: { $year: "$createdAt" },
                              month: { $month: "$createdAt" },
                            },
                            bookings: { $sum: 1 },
                          },
                        },
                      ],
                      paymentSummary: [
                        {
                          $match: {
                            paymentStatus: {
                              $in: ["paid", "partially_refunded", "refunded"],
                            },
                            stripePaymentIntentId: { $type: "string" },
                            paidAt: { $type: "date" },
                            currency: "BDT",
                          },
                        },
                        { $addFields: { netRevenue } },
                        {
                          $group: {
                            _id: "$stripePaymentIntentId",
                            revenue: { $min: "$netRevenue" },
                          },
                        },
                        {
                          $group: {
                            _id: null,
                            totalRevenue: { $sum: "$revenue" },
                            successfulPayments: { $sum: 1 },
                          },
                        },
                      ],
                      monthlyRevenue: [
                        {
                          $match: {
                            paymentStatus: {
                              $in: ["paid", "partially_refunded", "refunded"],
                            },
                            stripePaymentIntentId: { $type: "string" },
                            paidAt: { $type: "date" },
                            currency: "BDT",
                          },
                        },
                        { $addFields: { netRevenue } },
                        {
                          $group: {
                            _id: "$stripePaymentIntentId",
                            paidAt: { $min: "$paidAt" },
                            revenue: { $min: "$netRevenue" },
                          },
                        },
                        {
                          $match: {
                            paidAt: { $gte: firstMonth, $lt: nextMonth },
                          },
                        },
                        {
                          $group: {
                            _id: {
                              year: { $year: "$paidAt" },
                              month: { $month: "$paidAt" },
                            },
                            revenue: { $sum: "$revenue" },
                          },
                        },
                      ],
                    },
                  },
                ])
                .toArray(),
            ]);

          const users = userOverview?.[0] || {
            totalUsers: 0,
            customers: 0,
            owners: 0,
            admins: 0,
          };
          const vehicles = vehicleOverview?.[0] || {
            totalVehicles: 0,
            cars: 0,
            bikes: 0,
            approvedVehicles: 0,
            pendingVehicles: 0,
            rejectedVehicles: 0,
          };
          const bookingData = bookingOverview?.[0] || {};
          const bookingMetrics = bookingData.metrics?.[0] || {
            totalBookings: 0,
            pendingPaymentBookings: 0,
            pendingBookings: 0,
            confirmedBookings: 0,
            completedBookings: 0,
            rejectedBookings: 0,
            expiredBookings: 0,
          };
          const paymentMetrics = bookingData.paymentSummary?.[0] || {
            totalRevenue: 0,
            successfulPayments: 0,
          };
          const monthMap = new Map(
            monthlyPerformance.map((month) => [month.key, month]),
          );
          for (const item of bookingData.monthlyBookings || []) {
            const key = `${item._id.year}-${String(item._id.month).padStart(2, "0")}`;
            const month = monthMap.get(key);
            if (month) month.bookings = item.bookings;
          }
          for (const item of bookingData.monthlyRevenue || []) {
            const key = `${item._id.year}-${String(item._id.month).padStart(2, "0")}`;
            const month = monthMap.get(key);
            if (month) month.revenue = item.revenue;
          }

          return res.status(200).json({
            success: true,
            data: {
              metrics: {
                totalUsers: users.totalUsers,
                totalVehicles: vehicles.totalVehicles,
                totalBookings: bookingMetrics.totalBookings,
                totalRevenue: paymentMetrics.totalRevenue,
              },
              breakdown: {
                customers: users.customers,
                owners: users.owners,
                admins: users.admins,
                cars: vehicles.cars,
                bikes: vehicles.bikes,
                approvedVehicles: vehicles.approvedVehicles,
                pendingVehicles: vehicles.pendingVehicles,
                rejectedVehicles: vehicles.rejectedVehicles,
                pendingPaymentBookings: bookingMetrics.pendingPaymentBookings,
                pendingBookings: bookingMetrics.pendingBookings,
                confirmedBookings: bookingMetrics.confirmedBookings,
                completedBookings: bookingMetrics.completedBookings,
                rejectedBookings: bookingMetrics.rejectedBookings,
                expiredBookings: bookingMetrics.expiredBookings,
                successfulPayments: paymentMetrics.successfulPayments,
              },
              currency: "BDT",
              monthlyPerformance,
            },
          });
        } catch (error) {
          console.error("Admin dashboard aggregation failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to load admin dashboard data",
          });
        }
      },
    );

    const managedUserResponse = (user) => ({
      _id: user._id.toString(),
      name: user.name || "",
      email: user.email || "",
      image: user.image || "",
      role: user.role,
      previousRole: user.role === "blocked" ? user.previousRole || null : null,
      accountStatus: user.role === "blocked" ? "blocked" : "active",
      createdAt: user.createdAt || null,
      blockedAt: user.role === "blocked" ? user.blockedAt || null : null,
    });
    const managedUserRoles = ["customer", "owner", "admin"];
    const userManagementProjection = {
      _id: 1,
      name: 1,
      email: 1,
      image: 1,
      role: 1,
      previousRole: 1,
      createdAt: 1,
      blockedAt: 1,
    };

    app.get(
      "/api/v1/admin/users",
      requireAuth,
      requireRole("admin"),
      async (req, res) => {
        try {
          const parsePositiveInteger = (value, fallback, maximum) => {
            if (value === undefined) return fallback;
            if (
              typeof value !== "string" ||
              !/^[1-9]\d*$/.test(value) ||
              !Number.isSafeInteger(Number(value)) ||
              Number(value) > maximum
            ) {
              return null;
            }
            return Number(value);
          };
          const page = parsePositiveInteger(
            req.query.page,
            1,
            Number.MAX_SAFE_INTEGER,
          );
          const limit = parsePositiveInteger(req.query.limit, 20, 100);
          if (
            page === null ||
            limit === null ||
            (page - 1) * limit > Number.MAX_SAFE_INTEGER
          ) {
            return res.status(400).json({
              success: false,
              message:
                "Page must be a positive integer and limit must be between 1 and 100",
            });
          }

          const filter = {};
          if (req.query.role !== undefined) {
            const validRoles = [...managedUserRoles, "blocked"];
            if (
              typeof req.query.role !== "string" ||
              !validRoles.includes(req.query.role)
            ) {
              return res.status(400).json({
                success: false,
                message: "Invalid user role filter",
              });
            }
            filter.role = req.query.role;
          }

          if (req.query.search !== undefined) {
            if (
              typeof req.query.search !== "string" ||
              req.query.search.trim().length > 100
            ) {
              return res.status(400).json({
                success: false,
                message: "Search must be a string of 100 characters or fewer",
              });
            }
            const search = req.query.search.trim();
            if (search) {
              const searchRegex = new RegExp(escapeRegex(search), "i");
              filter.$or = [
                { name: searchRegex },
                { email: searchRegex },
              ];
            }
          }

          const [users, total] = await Promise.all([
            userCollection
              .find(filter, { projection: userManagementProjection })
              .sort({ createdAt: -1, _id: -1 })
              .skip((page - 1) * limit)
              .limit(limit)
              .toArray(),
            userCollection.countDocuments(filter),
          ]);

          return res.status(200).json({
            success: true,
            data: {
              users: users.map(managedUserResponse),
              pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit),
              },
            },
          });
        } catch (error) {
          console.error("Admin user list failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to load users",
          });
        }
      },
    );

    app.patch(
      "/api/v1/admin/users/:id/role",
      requireAuth,
      requireRole("admin"),
      async (req, res) => {
        try {
          const { id } = req.params;
          if (!/^[a-f\d]{24}$/i.test(id) || !ObjectId.isValid(id)) {
            return res.status(400).json({
              success: false,
              message: "Invalid user ID",
            });
          }
          if (id === req.user.sub) {
            return res.status(403).json({
              success: false,
              message: "You cannot change your own role",
            });
          }

          const roleBodySchema = z
            .object({ role: z.enum(managedUserRoles) })
            .strict();
          const parsedBody = roleBodySchema.safeParse(req.body);
          if (!parsedBody.success) {
            return res.status(400).json({
              success: false,
              message: "A valid customer, owner, or admin role is required",
            });
          }

          const targetId = new ObjectId(id);
          const target = await userCollection.findOne(
            { _id: targetId },
            { projection: { role: 1, previousRole: 1 } },
          );
          if (!target) {
            return res.status(404).json({
              success: false,
              message: "User not found",
            });
          }
          if (
            target.role !== "blocked" &&
            !managedUserRoles.includes(target.role)
          ) {
            return res.status(409).json({
              success: false,
              message: "This user has an unsupported role",
            });
          }

          const requestedRole = parsedBody.data.role;
          if (
            target.role === "admin" &&
            requestedRole !== "admin" &&
            (await userCollection.countDocuments({ role: "admin" })) <= 1
          ) {
            return res.status(409).json({
              success: false,
              message: "The last active admin cannot be demoted",
            });
          }

          const updateFilter = { _id: targetId, role: target.role };
          const update =
            target.role === "blocked"
              ? { $set: { previousRole: requestedRole, updatedAt: new Date() } }
              : { $set: { role: requestedRole, updatedAt: new Date() } };
          if (target.role === "blocked") {
            updateFilter.previousRole =
              target.previousRole === undefined
                ? { $exists: false }
                : target.previousRole;
          }
          const result = await userCollection.updateOne(updateFilter, update);
          if (result.matchedCount !== 1) {
            return res.status(409).json({
              success: false,
              message: "User role changed; refresh and try again",
            });
          }

          const updatedUser = await userCollection.findOne(
            { _id: targetId },
            { projection: userManagementProjection },
          );
          return res.status(200).json({
            success: true,
            message:
              target.role === "blocked"
                ? "Role to restore updated successfully"
                : "User role updated successfully",
            data: managedUserResponse(updatedUser),
          });
        } catch (error) {
          console.error("Admin user role update failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to update user role",
          });
        }
      },
    );

    app.patch(
      "/api/v1/admin/users/:id/block",
      requireAuth,
      requireRole("admin"),
      async (req, res) => {
        try {
          const { id } = req.params;
          if (!/^[a-f\d]{24}$/i.test(id) || !ObjectId.isValid(id)) {
            return res.status(400).json({
              success: false,
              message: "Invalid user ID",
            });
          }
          if (id === req.user.sub) {
            return res.status(403).json({
              success: false,
              message: "You cannot block your own account",
            });
          }

          const blockBodySchema = z
            .object({ reason: z.string().trim().max(500).optional() })
            .strict();
          const parsedBody = blockBodySchema.safeParse(req.body || {});
          if (!parsedBody.success) {
            return res.status(400).json({
              success: false,
              message: "Block reason must be 500 characters or fewer",
            });
          }

          const targetId = new ObjectId(id);
          const target = await userCollection.findOne(
            { _id: targetId },
            { projection: { role: 1 } },
          );
          if (!target) {
            return res.status(404).json({
              success: false,
              message: "User not found",
            });
          }
          if (target.role === "blocked") {
            return res.status(409).json({
              success: false,
              message: "User is already blocked",
            });
          }
          if (!managedUserRoles.includes(target.role)) {
            return res.status(409).json({
              success: false,
              message: "This user has an unsupported role",
            });
          }
          if (
            target.role === "admin" &&
            (await userCollection.countDocuments({ role: "admin" })) <= 1
          ) {
            return res.status(409).json({
              success: false,
              message: "The last active admin cannot be blocked",
            });
          }

          const now = new Date();
          const setFields = {
            role: "blocked",
            previousRole: target.role,
            blockedAt: now,
            blockedBy: req.user.sub,
            updatedAt: now,
          };
          const reason = parsedBody.data.reason?.trim();
          if (reason) setFields.blockReason = reason;
          const result = await userCollection.updateOne(
            { _id: targetId, role: target.role },
            { $set: setFields },
          );
          if (result.matchedCount !== 1) {
            return res.status(409).json({
              success: false,
              message: "User status changed; refresh and try again",
            });
          }

          const updatedUser = await userCollection.findOne(
            { _id: targetId },
            { projection: userManagementProjection },
          );
          return res.status(200).json({
            success: true,
            message: "User blocked successfully",
            data: managedUserResponse(updatedUser),
          });
        } catch (error) {
          console.error("Admin user block failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to block user",
          });
        }
      },
    );

    app.patch(
      "/api/v1/admin/users/:id/unblock",
      requireAuth,
      requireRole("admin"),
      async (req, res) => {
        try {
          const { id } = req.params;
          if (!/^[a-f\d]{24}$/i.test(id) || !ObjectId.isValid(id)) {
            return res.status(400).json({
              success: false,
              message: "Invalid user ID",
            });
          }

          const targetId = new ObjectId(id);
          const target = await userCollection.findOne(
            { _id: targetId },
            { projection: { role: 1, previousRole: 1 } },
          );
          if (!target) {
            return res.status(404).json({
              success: false,
              message: "User not found",
            });
          }
          if (target.role !== "blocked") {
            return res.status(409).json({
              success: false,
              message: "User is not blocked",
            });
          }
          if (!managedUserRoles.includes(target.previousRole)) {
            return res.status(409).json({
              success: false,
              message:
                "User has no valid previous role; set a restore role before unblocking",
            });
          }

          const updateFilter = { _id: targetId, role: "blocked" };
          updateFilter.previousRole = target.previousRole;
          const result = await userCollection.updateOne(
            updateFilter,
            {
              $set: { role: target.previousRole, updatedAt: new Date() },
              $unset: {
                previousRole: "",
                blockedAt: "",
                blockedBy: "",
                blockReason: "",
              },
            },
          );
          if (result.matchedCount !== 1) {
            return res.status(409).json({
              success: false,
              message: "User status changed; refresh and try again",
            });
          }

          const updatedUser = await userCollection.findOne(
            { _id: targetId },
            { projection: userManagementProjection },
          );
          return res.status(200).json({
            success: true,
            message: "User unblocked successfully",
            data: managedUserResponse(updatedUser),
          });
        } catch (error) {
          console.error("Admin user unblock failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to unblock user",
          });
        }
      },
    );

    const adminPaymentStatuses = [
      "unpaid",
      "paid",
      "failed",
      "refunded",
      "partially_refunded",
    ];
    const adminBookingStatuses = [
      "pending_payment",
      "pending_owner_approval",
      "confirmed",
      "rejected",
      "expired",
      "completed",
    ];
    const successfulPaymentStatuses = [
      "paid",
      "partially_refunded",
      "refunded",
    ];
    const paymentRelatedFilter = {
      $or: [
        { paymentStatus: { $exists: true } },
        { stripeSessionId: { $type: "string" } },
        { stripePaymentIntentId: { $type: "string" } },
        { paidAt: { $exists: true } },
      ],
    };
    const paymentIdentityExpression = {
      $cond: [
        {
          $and: [
            { $eq: [{ $type: "$stripePaymentIntentId" }, "string"] },
            { $ne: ["$stripePaymentIntentId", ""] },
          ],
        },
        "$stripePaymentIntentId",
        { $toString: "$_id" },
      ],
    };
    const paymentCurrencyExpression = {
      $cond: [
        {
          $and: [
            { $eq: [{ $type: "$currency" }, "string"] },
            { $ne: [{ $trim: { input: "$currency" } }, ""] },
          ],
        },
        { $toUpper: { $trim: { input: "$currency" } } },
        "UNKNOWN",
      ],
    };
    const netTransactionAmount = {
      $cond: [
        { $eq: ["$paymentStatus", "refunded"] },
        0,
        {
          $cond: [
            {
              $gt: [
                {
                  $subtract: [
                    { $ifNull: ["$totalAmount", 0] },
                    {
                      $cond: [
                        { $eq: ["$refund.status", "succeeded"] },
                        { $ifNull: ["$refund.amount", 0] },
                        0,
                      ],
                    },
                  ],
                },
                0,
              ],
            },
            {
              $subtract: [
                { $ifNull: ["$totalAmount", 0] },
                {
                  $cond: [
                    { $eq: ["$refund.status", "succeeded"] },
                    { $ifNull: ["$refund.amount", 0] },
                    0,
                  ],
                },
              ],
            },
            0,
          ],
        },
      ],
    };
    const verifiedPaymentFilter = {
      paymentStatus: { $in: successfulPaymentStatuses },
      stripePaymentIntentId: { $type: "string" },
      paidAt: { $type: "date" },
    };

    app.get(
      "/api/v1/admin/payments",
      requireAuth,
      requireRole("admin"),
      async (req, res) => {
        try {
          const parsePositiveInteger = (value, fallback, maximum) => {
            if (value === undefined) return fallback;
            if (
              typeof value !== "string" ||
              !/^[1-9]\d*$/.test(value) ||
              !Number.isSafeInteger(Number(value)) ||
              Number(value) > maximum
            ) {
              return null;
            }
            return Number(value);
          };
          const page = parsePositiveInteger(
            req.query.page,
            1,
            Number.MAX_SAFE_INTEGER,
          );
          const limit = parsePositiveInteger(req.query.limit, 20, 100);
          if (
            page === null ||
            limit === null ||
            (page - 1) * limit > Number.MAX_SAFE_INTEGER
          ) {
            return res.status(400).json({
              success: false,
              message:
                "Page must be a positive integer and limit must be between 1 and 100",
            });
          }

          const listConditions = [];
          if (req.query.paymentStatus !== undefined) {
            if (
              typeof req.query.paymentStatus !== "string" ||
              !adminPaymentStatuses.includes(req.query.paymentStatus)
            ) {
              return res.status(400).json({
                success: false,
                message: "Invalid payment status filter",
              });
            }
            listConditions.push({
              paymentStatus: req.query.paymentStatus,
            });
          }
          if (req.query.bookingStatus !== undefined) {
            if (
              typeof req.query.bookingStatus !== "string" ||
              !adminBookingStatuses.includes(req.query.bookingStatus)
            ) {
              return res.status(400).json({
                success: false,
                message: "Invalid booking status filter",
              });
            }
            listConditions.push({ status: req.query.bookingStatus });
          }
          if (req.query.currency !== undefined) {
            if (
              typeof req.query.currency !== "string" ||
              !/^[A-Za-z]{3}$/.test(req.query.currency)
            ) {
              return res.status(400).json({
                success: false,
                message: "Currency must be a three-letter code",
              });
            }
            listConditions.push({
              currency: req.query.currency.toUpperCase(),
            });
          }

          let fromDate;
          let toDate;
          if (req.query.fromDate !== undefined) {
            if (!isValidDateOnly(req.query.fromDate)) {
              return res.status(400).json({
                success: false,
                message: "fromDate must use YYYY-MM-DD format",
              });
            }
            fromDate = req.query.fromDate;
          }
          if (req.query.toDate !== undefined) {
            if (!isValidDateOnly(req.query.toDate)) {
              return res.status(400).json({
                success: false,
                message: "toDate must use YYYY-MM-DD format",
              });
            }
            toDate = req.query.toDate;
          }
          if (fromDate && toDate && fromDate > toDate) {
            return res.status(400).json({
              success: false,
              message: "fromDate cannot be after toDate",
            });
          }
          if (fromDate || toDate) {
            const paidAtRange = { $type: "date" };
            if (fromDate) {
              paidAtRange.$gte = new Date(`${fromDate}T00:00:00.000Z`);
            }
            if (toDate) {
              const exclusiveEnd = new Date(`${toDate}T00:00:00.000Z`);
              exclusiveEnd.setUTCDate(exclusiveEnd.getUTCDate() + 1);
              paidAtRange.$lt = exclusiveEnd;
            }
            listConditions.push({ paidAt: paidAtRange });
          }

          if (req.query.search !== undefined) {
            if (
              typeof req.query.search !== "string" ||
              req.query.search.trim().length > 160
            ) {
              return res.status(400).json({
                success: false,
                message: "Search must be a string of 160 characters or fewer",
              });
            }
            const search = req.query.search.trim();
            if (search) {
              const searchRegex = escapeRegex(search);
              listConditions.push({
                $or: [
                  {
                    $expr: {
                      $regexMatch: {
                        input: { $toString: "$_id" },
                        regex: searchRegex,
                        options: "i",
                      },
                    },
                  },
                  {
                    stripePaymentIntentId: {
                      $regex: searchRegex,
                      $options: "i",
                    },
                  },
                  {
                    stripeSessionId: {
                      $regex: searchRegex,
                      $options: "i",
                    },
                  },
                ],
              });
            }
          }

          const results = await bookingCollection
            .aggregate([
              { $match: paymentRelatedFilter },
              {
                $facet: {
                  counts: [
                    {
                      $group: {
                        _id: null,
                        totalTransactions: { $sum: 1 },
                        pendingPayments: {
                          $sum: {
                            $cond: [
                              {
                                $and: [
                                  { $eq: ["$paymentStatus", "unpaid"] },
                                  { $eq: ["$status", "pending_payment"] },
                                ],
                              },
                              1,
                              0,
                            ],
                          },
                        },
                        failedPayments: {
                          $sum: {
                            $cond: [
                              { $eq: ["$paymentStatus", "failed"] },
                              1,
                              0,
                            ],
                          },
                        },
                      },
                    },
                  ],
                  successfulPayments: [
                    { $match: verifiedPaymentFilter },
                    {
                      $addFields: {
                        paymentIdentity: paymentIdentityExpression,
                      },
                    },
                    { $group: { _id: "$paymentIdentity" } },
                    { $count: "count" },
                  ],
                  revenueByCurrency: [
                    { $match: verifiedPaymentFilter },
                    {
                      $addFields: {
                        paymentIdentity: paymentIdentityExpression,
                        normalizedCurrency: paymentCurrencyExpression,
                        netRevenue: netTransactionAmount,
                      },
                    },
                    {
                      $group: {
                        _id: "$paymentIdentity",
                        currency: { $first: "$normalizedCurrency" },
                        revenue: { $min: "$netRevenue" },
                      },
                    },
                    {
                      $group: {
                        _id: "$currency",
                        total: { $sum: "$revenue" },
                      },
                    },
                    { $sort: { _id: 1 } },
                  ],
                  availableCurrencies: [
                    {
                      $match: {
                        currency: { $type: "string" },
                      },
                    },
                    {
                      $group: {
                        _id: paymentCurrencyExpression,
                      },
                    },
                    { $sort: { _id: 1 } },
                  ],
                  filteredItems: [
                    ...(listConditions.length
                      ? [{ $match: { $and: listConditions } }]
                      : []),
                    {
                      $addFields: {
                        activityAt: {
                          $ifNull: [
                            "$paidAt",
                            { $ifNull: ["$updatedAt", "$createdAt"] },
                          ],
                        },
                      },
                    },
                    { $sort: { activityAt: -1, _id: -1 } },
                    { $skip: (page - 1) * limit },
                    { $limit: limit },
                    {
                      $lookup: {
                        from: "vehicle",
                        localField: "vehicleId",
                        foreignField: "_id",
                        as: "vehicle",
                      },
                    },
                    {
                      $unwind: {
                        path: "$vehicle",
                        preserveNullAndEmptyArrays: true,
                      },
                    },
                    {
                      $lookup: {
                        from: "user",
                        let: { customerId: { $toString: "$customerId" } },
                        pipeline: [
                          {
                            $match: {
                              $expr: {
                                $eq: [
                                  { $toString: "$_id" },
                                  "$$customerId",
                                ],
                              },
                            },
                          },
                          {
                            $project: {
                              _id: 1,
                              name: 1,
                              email: 1,
                            },
                          },
                        ],
                        as: "customer",
                      },
                    },
                    {
                      $unwind: {
                        path: "$customer",
                        preserveNullAndEmptyArrays: true,
                      },
                    },
                    {
                      $project: {
                        _id: 1,
                        vehicleId: 1,
                        startDate: 1,
                        endDate: 1,
                        rentalDays: 1,
                        pricePerDay: 1,
                        totalAmount: 1,
                        currency: 1,
                        status: 1,
                        paymentStatus: 1,
                        stripeSessionId: 1,
                        stripePaymentIntentId: 1,
                        paidAt: 1,
                        createdAt: 1,
                        updatedAt: 1,
                        refund: {
                          status: "$refund.status",
                          amount: "$refund.amount",
                          currency: "$refund.currency",
                        },
                        customer: {
                          name: "$customer.name",
                          email: "$customer.email",
                        },
                        vehicle: {
                          $cond: [
                            { $ifNull: ["$vehicle._id", false] },
                            {
                              brand: "$vehicle.brand",
                              model: "$vehicle.model",
                              vehicleType: "$vehicle.vehicleType",
                              image: {
                                $cond: [
                                  { $isArray: "$vehicle.images" },
                                  {
                                    $arrayElemAt: ["$vehicle.images", 0],
                                  },
                                  null,
                                ],
                              },
                            },
                            null,
                          ],
                        },
                      },
                    },
                  ],
                  filteredTotal: [
                    ...(listConditions.length
                      ? [{ $match: { $and: listConditions } }]
                      : []),
                    { $count: "count" },
                  ],
                },
              },
            ])
            .toArray();

          const aggregate = results[0] || {};
          const summary = aggregate.counts?.[0] || {
            totalTransactions: 0,
            pendingPayments: 0,
            failedPayments: 0,
          };
          const revenueByCurrency = (aggregate.revenueByCurrency || []).map(
            (item) => ({
              currency: item._id,
              amount: item.total,
            }),
          );
          const bdtRevenue =
            revenueByCurrency.find((item) => item.currency === "BDT")?.amount ||
            0;
          const total = aggregate.filteredTotal?.[0]?.count || 0;

          return res.status(200).json({
            success: true,
            data: {
              summary: {
                totalTransactions: summary.totalTransactions || 0,
                successfulPayments: aggregate.successfulPayments?.[0]?.count || 0,
                pendingPayments: summary.pendingPayments || 0,
                failedPayments: summary.failedPayments || 0,
                totalCollectedRevenue: bdtRevenue,
                currency: "BDT",
                revenueByCurrency,
                availableCurrencies: (aggregate.availableCurrencies || [])
                  .map((item) => item._id)
                  .filter((currency) => /^[A-Z]{3}$/.test(currency)),
              },
              transactions: aggregate.filteredItems || [],
              pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit),
              },
            },
          });
        } catch (error) {
          console.error("Admin transactions list failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to load payment transactions",
          });
        }
      },
    );

    app.get(
      "/api/v1/admin/payments/:bookingId",
      requireAuth,
      requireRole("admin"),
      async (req, res) => {
        try {
          const { bookingId } = req.params;
          if (!/^[a-f\d]{24}$/i.test(bookingId) || !ObjectId.isValid(bookingId)) {
            return res.status(400).json({
              success: false,
              message: "Invalid booking ID",
            });
          }
          const booking = await bookingCollection.findOne(
            { _id: new ObjectId(bookingId) },
            {
              projection: {
                vehicleId: 1,
                customerId: 1,
                startDate: 1,
                endDate: 1,
                rentalDays: 1,
                pricePerDay: 1,
                totalAmount: 1,
                currency: 1,
                status: 1,
                paymentStatus: 1,
                stripeSessionId: 1,
                stripePaymentIntentId: 1,
                paidAt: 1,
                createdAt: 1,
                updatedAt: 1,
                refund: {
                  status: 1,
                  amount: 1,
                  currency: 1,
                  stripeRefundId: 1,
                  reason: 1,
                  failureReason: 1,
                  requestedAt: 1,
                  completedAt: 1,
                },
              },
            },
          );
          if (!booking) {
            return res.status(404).json({
              success: false,
              message: "Payment transaction not found",
            });
          }

          const customerObjectId =
            typeof booking.customerId === "string" &&
            /^[a-f\d]{24}$/i.test(booking.customerId)
              ? new ObjectId(booking.customerId)
              : booking.customerId instanceof ObjectId
                ? booking.customerId
                : null;
          const [customer, vehicle] = await Promise.all([
            customerObjectId
              ? userCollection.findOne(
                  { _id: customerObjectId },
                  { projection: { name: 1, email: 1 } },
                )
              : null,
            booking.vehicleId
              ? vehicleCollection.findOne(
                  { _id: booking.vehicleId },
                  {
                    projection: {
                      brand: 1,
                      model: 1,
                      vehicleType: 1,
                      images: 1,
                      _id: 1,
                    },
                  },
                )
              : null,
          ]);

          return res.status(200).json({
            success: true,
            data: {
              _id: booking._id,
              vehicleId: booking.vehicleId || null,
              customerId:
                typeof booking.customerId === "string"
                  ? booking.customerId
                  : booking.customerId?.toString?.() || null,
              startDate: booking.startDate || null,
              endDate: booking.endDate || null,
              rentalDays: booking.rentalDays ?? null,
              pricePerDay: booking.pricePerDay ?? null,
              totalAmount: booking.totalAmount ?? null,
              currency: booking.currency || null,
              status: booking.status || null,
              paymentStatus: booking.paymentStatus || null,
              stripeSessionId: booking.stripeSessionId || null,
              stripePaymentIntentId: booking.stripePaymentIntentId || null,
              paidAt: booking.paidAt || null,
              createdAt: booking.createdAt || null,
              updatedAt: booking.updatedAt || null,
              refund: booking.refund
                ? {
                    status: booking.refund.status || null,
                    amount: booking.refund.amount ?? null,
                    currency: booking.refund.currency || null,
                    stripeRefundId: booking.refund.stripeRefundId || null,
                    reason: booking.refund.reason || null,
                    failureReason: booking.refund.failureReason || null,
                    requestedAt: booking.refund.requestedAt || null,
                    completedAt: booking.refund.completedAt || null,
                  }
                : null,
              customer: customer
                ? {
                    _id: customer._id,
                    name: customer.name || "",
                    email: customer.email || "",
                  }
                : null,
              vehicle: vehicle
                ? {
                    _id: vehicle._id,
                    brand: vehicle.brand || "",
                    model: vehicle.model || "",
                    vehicleType: vehicle.vehicleType || null,
                    images: Array.isArray(vehicle.images) ? vehicle.images : [],
                  }
                : null,
            },
          });
        } catch (error) {
          console.error("Admin transaction details failed:", error);
          return res.status(500).json({
            success: false,
            message: "Failed to load payment transaction",
          });
        }
      },
    );

    app.get("/api/v1/vehicles/:id", requireAuth, async (req, res, next) => {
      try {
        const { id } = req.params;

        // Validate MongoDB ObjectId
        if (!ObjectId.isValid(id)) {
          return res.status(400).json({
            success: false,
            message: "Invalid vehicle ID",
          });
        }

        const vehicle = await vehicleCollection.findOne(
          { _id: new ObjectId(id) },
        );

        if (!vehicle) {
          return res.status(404).json({
            success: false,
            message: "Vehicle not found",
          });
        }

        const isOwner = vehicle.ownerId === req.user.sub;
        const isAdmin = req.user.role === "admin";
        if (vehicle.status !== "approved" && !isOwner && !isAdmin) {
          return res.status(404).json({
            success: false,
            message: "Vehicle not found",
          });
        }

        if (!isOwner && !isAdmin) {
          delete vehicle.registrationNumber;
        }
        delete vehicle.ownerId;

        return res.status(200).json({
          success: true,
          message: "Vehicle details fetched successfully",
          data: vehicle,
        });
      } catch (error) {
        next(error);
      }
    });

    //------------------------------Booking Api -----------------------------------------------------

    app.get("/api/v1/vehicles/:id/availability", async (req, res) => {
      try {
        const { id } = req.params;
        const { startDate, endDate } = req.query;

        // Validate vehicle ID
        if (!ObjectId.isValid(id)) {
          return res.status(400).json({
            success: false,
            message: "Invalid vehicle ID",
          });
        }

        // Validate dates
        if (!isValidDateOnly(startDate) || !isValidDateOnly(endDate)) {
          return res.status(400).json({
            success: false,
            message: "Valid startDate and endDate are required (YYYY-MM-DD)",
          });
        }

        const rentalDays = getRentalDays(startDate, endDate);

        if (rentalDays < 1) {
          return res.status(400).json({
            success: false,
            message: "End date must be after start date",
          });
        }

        const today = new Date().toISOString().slice(0, 10);

        if (startDate < today) {
          return res.status(400).json({
            success: false,
            message: "Start date cannot be in the past",
          });
        }

        // Check vehicle
        const vehicle = await vehicleCollection.findOne(
          {
            _id: new ObjectId(id),
            status: "approved",
          },
          {
            projection: {
              brand: 1,
              model: 1,
              pricePerDay: 1,
            },
          },
        );

        if (!vehicle) {
          return res.status(404).json({
            success: false,
            message: "Vehicle not found or not available for booking",
          });
        }

        // Find overlapping active bookings
        const existingBooking = await bookingCollection.findOne({
          vehicleId: new ObjectId(id),

          $or: [
            {
              status: { $in: ["confirmed", "pending_owner_approval"] },
            },
            {
              status: "pending_payment",
              holdExpiresAt: { $gt: new Date() },
            },
          ],

          // Date overlap condition
          startDate: { $lt: endDate },
          endDate: { $gt: startDate },
        });

        const isAvailable = !existingBooking;

        const rentalPrice = rentalDays * vehicle.pricePerDay;

        return res.status(200).json({
          success: true,
          message: isAvailable
            ? "Vehicle is available for the selected dates"
            : "Vehicle is already booked for the selected dates",

          data: {
            vehicleId: vehicle._id,
            vehicleName: `${vehicle.brand} ${vehicle.model}`,

            startDate,
            endDate,

            rentalDays,
            pricePerDay: vehicle.pricePerDay,
            totalAmount: rentalPrice,

            currency: "BDT",
            isAvailable,
          },
        });
      } catch (error) {
        console.error("Availability check error:", error);

        return res.status(500).json({
          success: false,
          message: "Failed to check vehicle availability",
        });
      }
    });

    app.get("/api/v1/bookings", requireAuth, async (req, res) => {
      try {
        const parsePositiveInteger = (value, fallback, maximum) => {
          if (value === undefined) return fallback;
          if (
            typeof value !== "string" ||
            !/^[1-9]\d*$/.test(value) ||
            !Number.isSafeInteger(Number(value)) ||
            Number(value) > maximum
          ) {
            return null;
          }
          return Number(value);
        };
        const page = parsePositiveInteger(req.query.page, 1, Number.MAX_SAFE_INTEGER);
        const limit = parsePositiveInteger(req.query.limit, 20, 100);
        if (
          page === null ||
          limit === null ||
          (page - 1) * limit > Number.MAX_SAFE_INTEGER
        ) {
          return res.status(400).json({
            success: false,
            message: "Page must be a positive integer and limit must be between 1 and 100",
          });
        }
        const filter = {};

        if (req.user.role === "customer") {
          filter.customerId = req.user.sub;
        } else if (req.user.role === "owner") {
          filter["vehicle.ownerId"] = req.user.sub;
        } else if (req.user.role !== "admin") {
          return res.status(403).json({
            success: false,
            message: "You do not have permission to view bookings",
          });
        }

        if (req.query.status) {
          const validStatuses = [
            "pending_payment",
            "pending_owner_approval",
            "confirmed",
            "rejected",
            "expired",
            "completed",
          ];
          if (!validStatuses.includes(req.query.status)) {
            return res.status(400).json({
              success: false,
              message: "Invalid booking status filter",
            });
          }
          filter.status = req.query.status;
        }
        if (req.query.paymentStatus) {
          const validPaymentStatuses = [
            "unpaid",
            "paid",
            "failed",
            "refunded",
            "partially_refunded",
          ];
          if (!validPaymentStatuses.includes(req.query.paymentStatus)) {
            return res.status(400).json({
              success: false,
              message: "Invalid payment status filter",
            });
          }
          filter.paymentStatus = req.query.paymentStatus;
        }
        if (req.query.refundStatus) {
          if (
            !["not_required", "pending", "succeeded", "failed"].includes(
              req.query.refundStatus,
            )
          ) {
            return res.status(400).json({
              success: false,
              message: "Invalid refund status filter",
            });
          }
          filter["refund.status"] =
            req.query.refundStatus === "not_required"
              ? { $exists: false }
              : req.query.refundStatus;
        }

        const customerItemPipeline =
          req.user.role === "customer"
            ? []
            : [
                {
                  $lookup: {
                    from: "user",
                    let: { customerId: "$customerId" },
                    pipeline: [
                      {
                        $match: {
                          $expr: {
                            $eq: [{ $toString: "$_id" }, "$$customerId"],
                          },
                        },
                      },
                      {
                        $project: {
                          _id: 0,
                          name: 1,
                          email: 1,
                        },
                      },
                    ],
                    as: "customer",
                  },
                },
                {
                  $unwind: {
                    path: "$customer",
                    preserveNullAndEmptyArrays: true,
                  },
                },
              ];
        const customerItemProjection = {
          _id: 1,
          vehicleId: 1,
          startDate: 1,
          endDate: 1,
          rentalDays: 1,
          pricePerDay: 1,
          totalAmount: 1,
          currency: 1,
          status: 1,
          paymentStatus: 1,
          paidAt: 1,
          createdAt: 1,
          updatedAt: 1,
          refund: {
            status: "$refund.status",
            amount: "$refund.amount",
            currency: "$refund.currency",
            requestedAt: "$refund.requestedAt",
            completedAt: "$refund.completedAt",
          },
          vehicle: {
            $cond: [
              { $ifNull: ["$vehicle._id", false] },
              {
                _id: "$vehicle._id",
                brand: "$vehicle.brand",
                model: "$vehicle.model",
                vehicleType: "$vehicle.vehicleType",
                year: "$vehicle.year",
                images: "$vehicle.images",
                location: "$vehicle.location",
              },
              null,
            ],
          },
        };
        const bookingItemProjection =
          req.user.role === "customer"
            ? customerItemProjection
            : {
                _id: 1,
                vehicleId: 1,
                startDate: 1,
                endDate: 1,
                rentalDays: 1,
                pricePerDay: 1,
                totalAmount: 1,
                currency: 1,
                status: 1,
                paymentStatus: 1,
                paymentReviewStatus: 1,
                paidAt: 1,
                holdExpiresAt: 1,
                createdAt: 1,
                updatedAt: 1,
                refund: {
                  status: "$refund.status",
                  amount: "$refund.amount",
                  currency: "$refund.currency",
                  reason: "$refund.reason",
                  requestedAt: "$refund.requestedAt",
                  completedAt: "$refund.completedAt",
                  failureReason: "$refund.failureReason",
                  attempt: "$refund.attempt",
                },
                vehicle: {
                  _id: "$vehicle._id",
                  brand: "$vehicle.brand",
                  model: "$vehicle.model",
                  vehicleType: "$vehicle.vehicleType",
                  year: "$vehicle.year",
                  images: "$vehicle.images",
                  location: "$vehicle.location",
                },
                customer: {
                  name: "$customer.name",
                  email: "$customer.email",
                },
              };
        const preLookupMatchStages =
          req.user.role === "customer" ? [{ $match: filter }] : [];
        const postLookupMatchStages =
          req.user.role === "customer" ? [] : [{ $match: filter }];
        const results = await bookingCollection
          .aggregate([
            ...preLookupMatchStages,
            {
              $lookup: {
                from: "vehicle",
                localField: "vehicleId",
                foreignField: "_id",
                as: "vehicle",
              },
            },
            {
              $unwind: {
                path: "$vehicle",
                preserveNullAndEmptyArrays: true,
              },
            },
            ...postLookupMatchStages,
            { $sort: { createdAt: -1, _id: -1 } },
            {
              $facet: {
                items: [
                  { $skip: (page - 1) * limit },
                  { $limit: limit },
                  ...customerItemPipeline,
                  { $project: bookingItemProjection },
                ],
                total: [{ $count: "count" }],
              },
            },
          ])
          .toArray();
        const result = results[0] || { items: [], total: [] };
        const total = result.total[0]?.count || 0;

        return res.status(200).json({
          success: true,
          data: result.items,
          pagination: {
            page,
            limit,
            total,
            totalPages: Math.ceil(total / limit),
          },
        });
      } catch (error) {
        console.error("List bookings error:", error);
        return res.status(500).json({
          success: false,
          message: "Failed to load bookings",
        });
      }
    });

    app.get("/api/v1/bookings/:id", requireAuth, async (req, res) => {
      try {
        if (!ObjectId.isValid(req.params.id)) {
          return res.status(400).json({
            success: false,
            message: "Invalid booking ID",
          });
        }

        const booking = await bookingCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!booking) {
          return res.status(404).json({
            success: false,
            message: "Booking not found",
          });
        }

        const vehicle = await vehicleCollection.findOne({
          _id: booking.vehicleId,
        });
        const canAccess =
          req.user.role === "admin" ||
          (req.user.role === "customer" &&
            booking.customerId === req.user.sub) ||
          (req.user.role === "owner" && vehicle?.ownerId === req.user.sub);
        if (!canAccess) {
          return res.status(403).json({
            success: false,
            message: "You do not have permission to view this booking",
          });
        }

        const customer =
          req.user.role !== "customer" && ObjectId.isValid(booking.customerId)
          ? await userCollection.findOne(
              { _id: new ObjectId(booking.customerId) },
              { projection: { name: 1, email: 1 } },
            )
          : null;
        const safeBooking = safeBookingResponse(booking);
        const customerBooking = {
          _id: booking._id,
          vehicleId: booking.vehicleId,
          startDate: booking.startDate,
          endDate: booking.endDate,
          rentalDays: booking.rentalDays,
          pricePerDay: booking.pricePerDay,
          totalAmount: booking.totalAmount,
          currency: booking.currency,
          status: booking.status,
          paymentStatus: booking.paymentStatus,
          paidAt: booking.paidAt,
          createdAt: booking.createdAt,
          updatedAt: booking.updatedAt,
        };

        return res.status(200).json({
          success: true,
          data: {
            ...(req.user.role === "customer" ? customerBooking : safeBooking),
            vehicle: vehicle
              ? {
                  _id: vehicle._id,
                  brand: vehicle.brand,
                  model: vehicle.model,
                  vehicleType: vehicle.vehicleType,
                  year: vehicle.year,
                  images: vehicle.images,
                  location: vehicle.location,
                }
              : null,
            ...(req.user.role === "customer"
              ? {
                  refund: booking.refund
                    ? {
                        status: booking.refund.status,
                        amount: booking.refund.amount,
                        currency: booking.refund.currency,
                        requestedAt: booking.refund.requestedAt,
                        completedAt: booking.refund.completedAt,
                      }
                    : null,
                }
              : {
                  customer: customer
                    ? { name: customer.name, email: customer.email }
                    : null,
                  refund: booking.refund
                    ? {
                        status: booking.refund.status,
                        amount: booking.refund.amount,
                        currency: booking.refund.currency,
                        reason: booking.refund.reason,
                        requestedAt: booking.refund.requestedAt,
                        completedAt: booking.refund.completedAt,
                        failureReason: booking.refund.failureReason,
                        attempt: booking.refund.attempt,
                      }
                    : null,
                }),
          },
        });
      } catch (error) {
        console.error("Get booking error:", error);
        return res.status(500).json({
          success: false,
          message: "Failed to load booking",
        });
      }
    });

    app.post(
      "/api/v1/bookings/:id/reconcile-payment",
      requireAuth,
      async (req, res) => {
        try {
          if (!ObjectId.isValid(req.params.id)) {
            return res.status(400).json({
              success: false,
              message: "Invalid booking ID",
            });
          }
          if (!["customer", "admin"].includes(req.user.role)) {
            return res.status(403).json({
              success: false,
              message: "You cannot verify this booking payment",
            });
          }

          let booking = await bookingCollection.findOne({
            _id: new ObjectId(req.params.id),
          });
          if (!booking) {
            return res.status(404).json({
              success: false,
              message: "Booking not found",
            });
          }
          if (
            req.user.role === "customer" &&
            booking.customerId !== req.user.sub
          ) {
            return res.status(403).json({
              success: false,
              message: "You cannot verify this booking payment",
            });
          }

          if (
            ["paid", "refunded", "partially_refunded"].includes(
              booking.paymentStatus,
            )
          ) {
            return res.status(200).json({
              success: true,
              data: {
                _id: booking._id,
                status: booking.status,
                paymentStatus: booking.paymentStatus,
                paymentReviewStatus: booking.paymentReviewStatus,
                paidAt: booking.paidAt,
              },
            });
          }
          if (!booking.stripeSessionId) {
            return res.status(409).json({
              success: false,
              message: "No Checkout Session exists for this booking",
            });
          }

          const checkoutSession = await stripe.checkout.sessions.retrieve(
            booking.stripeSessionId,
          );
          if (!checkoutSessionMatchesBooking(booking, checkoutSession)) {
            console.error("[Payment reconciliation] Session mismatch", {
              bookingId: booking._id.toString(),
              sessionId: booking.stripeSessionId,
            });
            return res.status(409).json({
              success: false,
              message: "Checkout Session does not match this booking",
            });
          }

          if (
            checkoutSession.status !== "complete" ||
            checkoutSession.payment_status !== "paid"
          ) {
            return res.status(200).json({
              success: true,
              data: {
                _id: booking._id,
                status: booking.status,
                paymentStatus: booking.paymentStatus,
              },
            });
          }

          booking = await syncVerifiedPayment(booking, checkoutSession);
          if (booking.paymentStatus !== "paid") {
            return res.status(409).json({
              success: false,
              message: "Payment needs administrative review",
              data: {
                _id: booking._id,
                status: booking.status,
                paymentStatus: booking.paymentStatus,
                paymentReviewStatus: booking.paymentReviewStatus,
              },
            });
          }

          return res.status(200).json({
            success: true,
            data: {
              _id: booking._id,
              status: booking.status,
              paymentStatus: booking.paymentStatus,
              paymentReviewStatus: booking.paymentReviewStatus,
              paidAt: booking.paidAt,
            },
          });
        } catch (error) {
          console.error("Payment reconciliation error:", error.message);
          return res.status(error.statusCode || 502).json({
            success: false,
            message:
              error.statusCode === 409
                ? error.message
                : "Unable to verify payment with Stripe",
          });
        }
      },
    );

    app.patch(
      "/api/v1/bookings/:id/status",
      requireAuth,
      requireRole("owner", "admin"),
      async (req, res) => {
        try {
          if (!ObjectId.isValid(req.params.id)) {
            return res.status(400).json({
              success: false,
              message: "Invalid booking ID",
            });
          }
          const nextStatus = req.body?.status;
          if (!["confirmed", "rejected", "completed"].includes(nextStatus)) {
            return res.status(400).json({
              success: false,
              message: "Status must be confirmed, rejected, or completed",
            });
          }

          let booking = await bookingCollection.findOne({
            _id: new ObjectId(req.params.id),
          });
          if (!booking) {
            return res.status(404).json({
              success: false,
              message: "Booking not found",
            });
          }

          const vehicle = await vehicleCollection.findOne(
            { _id: booking.vehicleId },
            { projection: { ownerId: 1 } },
          );
          if (req.user.role === "owner" && vehicle?.ownerId !== req.user.sub) {
            return res.status(403).json({
              success: false,
              message: "You cannot manage this booking",
            });
          }

          if (nextStatus === "confirmed" || nextStatus === "completed") {
            const allowedCurrentStatus =
              nextStatus === "confirmed"
                ? "pending_owner_approval"
                : "confirmed";
            const result = await bookingCollection.updateOne(
              {
                _id: booking._id,
                status: allowedCurrentStatus,
                paymentStatus: "paid",
              },
              {
                $set: { status: nextStatus, updatedAt: new Date() },
              },
            );
            if (result.matchedCount !== 1) {
              return res.status(409).json({
                success: false,
                message: `Booking cannot be ${nextStatus} from its current state`,
              });
            }
            booking = await bookingCollection.findOne({ _id: booking._id });
            return res.status(200).json({
              success: true,
              data: safeBookingResponse(booking),
            });
          }

          if (booking.status === "rejected") {
            return res.status(200).json({
              success: true,
              data: safeBookingResponse(booking),
            });
          }

          if (
            booking.status === "pending_payment" &&
            booking.paymentStatus === "unpaid"
          ) {
            if (booking.stripeSessionId) {
              let checkoutSession = await stripe.checkout.sessions.retrieve(
                booking.stripeSessionId,
              );
              if (!checkoutSessionMatchesBooking(booking, checkoutSession)) {
                return res.status(409).json({
                  success: false,
                  message: "Checkout Session does not match this booking",
                });
              }
              if (checkoutSession.payment_status === "paid") {
                booking = await syncVerifiedPayment(booking, checkoutSession);
              } else if (checkoutSession.status === "open") {
                await stripe.checkout.sessions.expire(booking.stripeSessionId);
                checkoutSession = await stripe.checkout.sessions.retrieve(
                  booking.stripeSessionId,
                );
                if (checkoutSession.payment_status === "paid") {
                  booking = await syncVerifiedPayment(booking, checkoutSession);
                } else if (checkoutSession.status !== "expired") {
                  return res.status(409).json({
                    success: false,
                    message: "Checkout is still being processed",
                  });
                }
              } else if (checkoutSession.status === "complete") {
                return res.status(409).json({
                  success: false,
                  message: "Payment is still being processed",
                });
              }
            }

            if (
              booking.status === "pending_payment" &&
              booking.paymentStatus === "unpaid"
            ) {
              const rejectFilter = {
                _id: booking._id,
                status: "pending_payment",
                paymentStatus: "unpaid",
              };
              if (booking.stripeSessionId) {
                rejectFilter.stripeSessionId = booking.stripeSessionId;
              } else {
                rejectFilter.$or = [
                  { stripeSessionId: { $exists: false } },
                  { stripeSessionId: null },
                ];
              }
              const result = await bookingCollection.updateOne(rejectFilter, {
                $set: {
                  status: "rejected",
                  holdExpiresAt: new Date(),
                  updatedAt: new Date(),
                },
              });
              if (result.matchedCount !== 1) {
                return res.status(409).json({
                  success: false,
                  message: "Booking state changed; refresh and try again",
                });
              }
              booking = await bookingCollection.findOne({ _id: booking._id });
              return res.status(200).json({
                success: true,
                data: safeBookingResponse(booking),
              });
            }
          }

          if (
            booking.status !== "pending_owner_approval" ||
            booking.paymentStatus !== "paid" ||
            !booking.stripePaymentIntentId
          ) {
            return res.status(409).json({
              success: false,
              message: "Booking cannot be rejected from its current state",
            });
          }

          const attempt = Math.max(1, Number(booking.refund?.attempt) || 1);
          const now = new Date();
          const claim = await bookingCollection.updateOne(
            {
              _id: booking._id,
              status: "pending_owner_approval",
              paymentStatus: "paid",
              stripePaymentIntentId: booking.stripePaymentIntentId,
              "refund.status": { $exists: false },
            },
            {
              $set: {
                status: "rejected",
                paymentReviewStatus: "refund_pending",
                refund: {
                  status: "pending",
                  amount: booking.totalAmount,
                  currency: booking.currency,
                  reason: "owner_rejected",
                  attempt,
                  requestedAt: now,
                  completedAt: null,
                  failureReason: null,
                },
                updatedAt: now,
              },
            },
          );
          if (claim.matchedCount !== 1) {
            const current = await bookingCollection.findOne({
              _id: booking._id,
            });
            if (
              current?.status === "rejected" &&
              current.paymentStatus === "refunded"
            ) {
              return res.status(200).json({
                success: true,
                data: safeBookingResponse(current),
              });
            }
            return res.status(409).json({
              success: false,
              message: "Booking has already been processed",
            });
          }

          booking = await bookingCollection.findOne({ _id: booking._id });
          try {
            booking = await executeRefundAttempt(booking, attempt);
          } catch (error) {
            console.error("Automatic booking refund failed:", error.message);
            booking = await bookingCollection.findOne({ _id: booking._id });
            return res.status(502).json({
              success: false,
              message: "Booking rejected, but the refund needs to be retried",
              data: safeBookingResponse(booking),
            });
          }

          return res.status(200).json({
            success: true,
            data: safeBookingResponse(booking),
          });
        } catch (error) {
          console.error("Update booking status error:", error.message);
          return res.status(502).json({
            success: false,
            message: "Unable to update booking status",
          });
        }
      },
    );

    app.post(
      "/api/v1/bookings/:id/refund-retry",
      requireAuth,
      requireRole("admin"),
      async (req, res) => {
        try {
          if (!ObjectId.isValid(req.params.id)) {
            return res.status(400).json({
              success: false,
              message: "Invalid booking ID",
            });
          }

          const booking = await bookingCollection.findOne({
            _id: new ObjectId(req.params.id),
          });
          if (!booking) {
            return res.status(404).json({
              success: false,
              message: "Booking not found",
            });
          }
          if (
            booking.status !== "rejected" ||
            booking.paymentStatus !== "paid" ||
            !booking.stripePaymentIntentId
          ) {
            return res.status(409).json({
              success: false,
              message: "This booking is not eligible for a refund",
            });
          }
          if (booking.refund?.status === "pending") {
            return res.status(409).json({
              success: false,
              message: "A refund is already being processed",
            });
          }
          if (booking.refund?.status === "succeeded") {
            return res.status(409).json({
              success: false,
              message: "This booking has already been refunded",
            });
          }
          if (
            booking.refund?.status !== "failed" &&
            booking.paymentReviewStatus !== "refund_required"
          ) {
            return res.status(409).json({
              success: false,
              message: "No failed refund is available to retry",
            });
          }

          const previousAttempt = Number(booking.refund?.attempt) || 0;
          const newAttempt =
            booking.refund?.status === "failed" && booking.refund.stripeRefundId
              ? previousAttempt + 1
              : Math.max(1, previousAttempt);
          const now = new Date();
          const claimFilter = {
            _id: booking._id,
            status: "rejected",
            paymentStatus: { $in: ["paid", "partially_refunded"] },
            stripePaymentIntentId: booking.stripePaymentIntentId,
            "refund.status": booking.refund?.status || { $exists: false },
            "refund.attempt": booking.refund?.attempt ?? { $exists: false },
          };
          const claimUpdate = {
            $set: {
              paymentReviewStatus: "refund_pending",
              "refund.status": "pending",
              "refund.amount": booking.totalAmount,
              "refund.currency": booking.currency,
              "refund.reason":
                booking.refund?.reason || "booking_no_longer_available",
              "refund.attempt": newAttempt,
              "refund.requestedAt": now,
              "refund.completedAt": null,
              "refund.failureReason": null,
              updatedAt: now,
            },
          };
          if (newAttempt > previousAttempt) {
            claimUpdate.$unset = { "refund.stripeRefundId": "" };
          }

          const claim = await bookingCollection.updateOne(
            claimFilter,
            claimUpdate,
          );
          if (claim.matchedCount !== 1) {
            return res.status(409).json({
              success: false,
              message: "Refund state changed; refresh and try again",
            });
          }

          const claimedBooking = await bookingCollection.findOne({
            _id: booking._id,
          });
          try {
            const updatedBooking = await executeRefundAttempt(
              claimedBooking,
              newAttempt,
            );
            return res.status(200).json({
              success: true,
              data: safeBookingResponse(updatedBooking),
            });
          } catch (error) {
            console.error("Manual booking refund retry failed:", error.message);
            const updatedBooking = await bookingCollection.findOne({
              _id: booking._id,
            });
            return res.status(502).json({
              success: false,
              message: "Refund failed; the booking remains flagged for review",
              data: safeBookingResponse(updatedBooking),
            });
          }
        } catch (error) {
          console.error("Retry booking refund error:", error.message);
          return res.status(500).json({
            success: false,
            message: "Failed to retry refund",
          });
        }
      },
    );

    app.post("/api/v1/bookings", requireAuth, async (req, res) => {
      const session = client.startSession();

      try {
        const { vehicleId, startDate, endDate } = req.body;

        // Validate vehicle ID
        if (!ObjectId.isValid(vehicleId)) {
          return res.status(400).json({
            success: false,
            message: "Invalid vehicle ID",
          });
        }

        // Validate dates
        if (!isValidDateOnly(startDate) || !isValidDateOnly(endDate)) {
          return res.status(400).json({
            success: false,
            message: "Valid startDate and endDate are required (YYYY-MM-DD)",
          });
        }

        const rentalDays = getRentalDays(startDate, endDate);

        if (rentalDays < 1) {
          return res.status(400).json({
            success: false,
            message: "End date must be after start date",
          });
        }

        const today = new Date().toISOString().slice(0, 10);

        if (startDate < today) {
          return res.status(400).json({
            success: false,
            message: "Start date cannot be in the past",
          });
        }

        const vehicleObjectId = new ObjectId(vehicleId);
        const customerId = req.user.sub;

        let createdBooking;

        await session.withTransaction(async () => {
          // Find approved vehicle
          const vehicle = await vehicleCollection.findOne(
            {
              _id: vehicleObjectId,
              status: "approved",
            },
            { session },
          );

          if (!vehicle) {
            const error = new Error("Vehicle not found or not available");
            error.statusCode = 404;
            throw error;
          }

          // Prevent owner from booking their own vehicle
          if (vehicle.ownerId === customerId) {
            const error = new Error("You cannot book your own vehicle");
            error.statusCode = 403;
            throw error;
          }

          /*
          Write to the vehicle document inside the transaction.
          Concurrent booking attempts for the same vehicle will
          contend on this document.
        */
          const vehicleLock = await vehicleCollection.updateOne(
            { _id: vehicleObjectId },
            {
              $inc: { bookingVersion: 1 },
              $set: { updatedAt: new Date() },
            },
            { session },
          );

          if (vehicleLock.matchedCount !== 1) {
            const error = new Error("Unable to reserve this vehicle");
            error.statusCode = 409;
            throw error;
          }

          // Check overlapping bookings again inside transaction
          const existingBooking = await bookingCollection.findOne(
            {
              vehicleId: vehicleObjectId,

              $or: [
                {
                  status: { $in: ["confirmed", "pending_owner_approval"] },
                },
                {
                  status: "pending_payment",
                  holdExpiresAt: { $gt: new Date() },
                },
              ],

              startDate: { $lt: endDate },
              endDate: { $gt: startDate },
            },
            { session },
          );

          if (existingBooking) {
            const error = new Error(
              "Vehicle is already booked for the selected dates",
            );
            error.statusCode = 409;
            throw error;
          }

          // Calculate price on backend
          const pricePerDay = vehicle.pricePerDay;
          const totalAmount = rentalDays * pricePerDay;

          // Temporary booking hold
          const now = new Date();
          const holdExpiresAt = new Date(now.getTime() + 30 * 60 * 1000);

          const newBooking = {
            vehicleId: vehicleObjectId,
            customerId,

            startDate,
            endDate,

            rentalDays,
            pricePerDay,
            totalAmount,
            currency: "BDT",

            status: "pending_payment",
            paymentStatus: "unpaid",

            holdExpiresAt,

            createdAt: now,
            updatedAt: now,
          };

          const result = await bookingCollection.insertOne(newBooking, {
            session,
          });

          createdBooking = {
            _id: result.insertedId,
            ...newBooking,
          };
        });

        return res.status(201).json({
          success: true,
          message: "Booking created. Please complete your payment.",
          data: createdBooking,
        });
      } catch (error) {
        console.error("Create booking error:", error);

        return res.status(error.statusCode || 500).json({
          success: false,
          message: error.statusCode
            ? error.message
            : "Failed to create booking",
        });
      } finally {
        await session.endSession();
      }
    });

    app.post(
      "/api/v1/payments/checkout-session",
      requireAuth,
      async (req, res) => {
        try {
          const rawClientUrl = (process.env.CLIENT_URL || "").trim();
          if (!rawClientUrl) {
            console.error("CLIENT_URL is not configured");
            return res.status(500).json({
              success: false,
              message: "Checkout is not configured",
            });
          }

          let clientOrigin;
          try {
            const clientUrl = new URL(rawClientUrl);
            if (
              !["http:", "https:"].includes(clientUrl.protocol) ||
              clientUrl.username ||
              clientUrl.password
            ) {
              throw new Error("Invalid client URL");
            }
            clientOrigin = clientUrl.origin;
          } catch {
            console.error("CLIENT_URL is invalid");
            return res.status(500).json({
              success: false,
              message: "Checkout is not configured",
            });
          }

          const { bookingId } = req.body;
          if (!ObjectId.isValid(bookingId)) {
            return res.status(400).json({
              success: false,
              message: "A valid bookingId is required",
            });
          }

          const bookingObjectId = new ObjectId(bookingId);
          const booking = await bookingCollection.findOne({
            _id: bookingObjectId,
          });

          if (!booking) {
            return res.status(404).json({
              success: false,
              message: "Booking not found",
            });
          }

          if (booking.customerId !== req.user.sub) {
            return res.status(403).json({
              success: false,
              message: "You cannot pay for this booking",
            });
          }

          if (
            booking.status !== "pending_payment" ||
            booking.paymentStatus !== "unpaid"
          ) {
            return res.status(409).json({
              success: false,
              message: "This booking is no longer awaiting payment",
            });
          }

          const now = new Date();
          const holdExpiresAt = new Date(booking.holdExpiresAt);
          if (
            Number.isNaN(holdExpiresAt.getTime()) ||
            holdExpiresAt.getTime() <= now.getTime()
          ) {
            return res.status(409).json({
              success: false,
              message:
                "The booking hold has expired. Please create a new booking.",
            });
          }

          if (booking.stripeSessionId) {
            const existingSession = await stripe.checkout.sessions.retrieve(
              booking.stripeSessionId,
            );

            if (
              existingSession.status === "open" &&
              existingSession.expires_at * 1000 > now.getTime() &&
              existingSession.url
            ) {
              return res.status(200).json({
                success: true,
                data: {
                  sessionId: existingSession.id,
                  url: existingSession.url,
                  expiresAt: new Date(existingSession.expires_at * 1000),
                },
              });
            }

            if (existingSession.status === "expired") {
              await bookingCollection.updateOne(
                {
                  _id: bookingObjectId,
                  customerId: req.user.sub,
                  status: "pending_payment",
                  stripeSessionId: existingSession.id,
                },
                {
                  $set: {
                    status: "expired",
                    holdExpiresAt: new Date(),
                    updatedAt: new Date(),
                  },
                },
              );
            }

            return res.status(409).json({
              success: false,
              message: "This checkout session is no longer available",
            });
          }

          const vehicle = await vehicleCollection.findOne({
            _id: booking.vehicleId,
            status: "approved",
          });
          if (!vehicle) {
            return res.status(409).json({
              success: false,
              message: "This vehicle is no longer available for booking",
            });
          }

          const amount = toStripeMinorUnits(booking.totalAmount);
          const currency =
            typeof booking.currency === "string"
              ? booking.currency.toLowerCase()
              : "";
          const vehicleName = [vehicle.brand, vehicle.model]
            .filter((part) => typeof part === "string" && part.trim())
            .join(" ");

          if (amount === null || !/^[a-z]{3}$/.test(currency) || !vehicleName) {
            return res.status(409).json({
              success: false,
              message: "The booking does not contain valid payment details",
            });
          }

          const expiresAt = Math.ceil(Date.now() / 1000) + 30 * 60;
          const checkoutSession = await stripe.checkout.sessions.create(
            {
              mode: "payment",
              client_reference_id: bookingObjectId.toString(),
              metadata: {
                bookingId: bookingObjectId.toString(),
                customerId: req.user.sub,
              },
              line_items: [
                {
                  price_data: {
                    currency,
                    unit_amount: amount,
                    product_data: { name: vehicleName },
                  },
                  quantity: 1,
                },
              ],
              success_url: `${clientOrigin}/booking/success?bookingId=${bookingObjectId}`,
              cancel_url: `${clientOrigin}/vehicles/${booking.vehicleId}?checkout=cancelled`,
              expires_at: expiresAt,
            },
            {
              idempotencyKey: `booking-checkout-${bookingObjectId}-${new Date(
                booking.createdAt,
              ).getTime()}`,
            },
          );

          const sessionExpiresAt = new Date(checkoutSession.expires_at * 1000);
          const updateResult = await bookingCollection.updateOne(
            {
              _id: bookingObjectId,
              customerId: req.user.sub,
              status: "pending_payment",
              paymentStatus: "unpaid",
              stripeSessionId: { $exists: false },
              holdExpiresAt: booking.holdExpiresAt,
            },
            {
              $set: {
                stripeSessionId: checkoutSession.id,
                holdExpiresAt: sessionExpiresAt,
                updatedAt: new Date(),
              },
            },
          );

          if (updateResult.matchedCount !== 1) {
            const latestBooking = await bookingCollection.findOne({
              _id: bookingObjectId,
              customerId: req.user.sub,
            });

            if (latestBooking?.stripeSessionId === checkoutSession.id) {
              return res.status(200).json({
                success: true,
                data: {
                  sessionId: checkoutSession.id,
                  url: checkoutSession.url,
                  expiresAt: sessionExpiresAt,
                },
              });
            }

            try {
              if (checkoutSession.status === "open") {
                await stripe.checkout.sessions.expire(checkoutSession.id);
              }
            } catch (error) {
              console.error(
                "Unable to expire an unlinked Checkout Session:",
                error,
              );
            }

            return res.status(409).json({
              success: false,
              message: "The booking changed before checkout could be started",
            });
          }

          return res.status(201).json({
            success: true,
            data: {
              sessionId: checkoutSession.id,
              url: checkoutSession.url,
              expiresAt: sessionExpiresAt,
            },
          });
        } catch (error) {
          console.error("Create checkout session error:", error);
          return res.status(error.statusCode || 502).json({
            success: false,
            message: error.statusCode
              ? error.message
              : "Unable to start secure checkout. Please try again.",
          });
        }
      },
    );

// 404 Handler (Express 5 compatible)...........................
app.use((req, res) => {
  return res.status(404).json({
    success: false,
    message: "Route not found",
  });
});

// Global Error Handler.........................................
app.use((error, req, res, next) => {
  if (res.headersSent) {
    return next(error);
  }

  // Handle malformed JSON request bodies cleanly
  if (error?.type === "entity.parse.failed") {
    return res.status(400).json({
      success: false,
      message: "Invalid JSON payload",
    });
  }

  const statusCode =
    Number.isInteger(error.statusCode) && error.statusCode >= 400
      ? error.statusCode
      : 500;
  if (statusCode >= 500) {
    console.error("Unhandled API error:", error);
  }

  return res.status(statusCode).json({
    success: false,
    message:
      statusCode < 500 ? error.message : "An unexpected server error occurred",
    ...(error.errors ? { errors: error.errors } : {}),
  });
});

// Start HTTP server only when executed directly (local development).
// On Vercel serverless, the exported Express app is invoked per request.
const startServer = async () => {
  try {
    await ensureDbConnection();
    await client.db("admin").command({ ping: 1 });
    console.log(
      "Pinged your deployment. You successfully connected to MongoDB!",
    );
    if (!issuer) {
      console.warn(
        "Warning: BETTER_AUTH_URL is not configured or invalid. Protected routes will fail until it is set.",
      );
    }
    if (!(process.env.CLIENT_URL || "").trim()) {
      console.warn(
        "Warning: CLIENT_URL is not configured. CORS and Stripe checkout redirect URLs require it.",
      );
    }
    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Failed to start server:", error.message);
    process.exit(1);
  }
};

if (require.main === module) {
  startServer();
}

module.exports = app;

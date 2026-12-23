const express = require("express");
const dotenv = require("dotenv");
const { createRemoteJWKSet, jwtVerify } = require("jose-cjs");
const cors = require("cors");
const { z } = require("zod");

const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");

dotenv.config();
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);
const app = express();
const PORT = process.env.PORT;

// Middleware....................................................
app.use(cors());
app.use(express.json());

//Authentication Validation************

const issuer = new URL(process.env.BETTER_AUTH_URL).origin;

const jwks = createRemoteJWKSet(new URL("/api/auth/jwks", issuer));

const requireAuth = async (req, res, next) => {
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
    const user = await client
      .db(process.env.DATABASE)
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
      return next(new ApiError(401, "Authentication account no longer exists"));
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

//role verification********************************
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

//Zod Validation *************************************
const { vehicleSchema } = require("./vehicle.schema");

// Routes
app.get("/", (req, res) => {
  res.send("Hello World!");
});

const uri = process.env.MONGODB_URI;

// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

////Utils
class ApiError extends Error {
  constructor(statusCode, message, errors = null) {
    super(message);

    this.name = "ApiError";
    this.statusCode = statusCode;
    this.errors = errors;

    Error.captureStackTrace(this, this.constructor);
  }
}

async function run() {
  try {
    const DB = await client.db(process.env.DATABASE);
    const vehicleCollection = DB.collection("vehicle");
    const userCollection = DB.collection("user");
    // Vehicle  api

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
            status: "pending",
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

        if (vehicleType && ["car", "bike"].includes(vehicleType)) {
          filter.vehicleType = vehicleType;
        }

        if (brand) {
          filter.brand = {
            $regex: `^${escapeRegex(brand.trim())}$`,
            $options: "i",
          };
        }

        if (fuelType) {
          filter.fuelType = fuelType;
        }

        if (transmission) {
          filter.transmission = transmission;
        }

        if (city) {
          filter["location.city"] = {
            $regex: escapeRegex(city.trim()),
            $options: "i",
          };
        }

        if (area) {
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
        if (search && search.trim()) {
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

        // Find vehicle
        const vehicle = await vehicleCollection.findOne(
          {
            _id: new ObjectId(id),
            status: "approved",
          },
          {
            projection: {
              registrationNumber: 0,
              ownerId: 0,
            },
          },
        );

        // Vehicle not found or not approved
        if (!vehicle) {
          return res.status(404).json({
            success: false,
            message: "Vehicle not found",
          });
        }

        return res.status(200).json({
          success: true,
          message: "Vehicle details fetched successfully",
          data: vehicle,
        });
      } catch (error) {
        next(error);
      }
    });

    await client.db("admin").command({ ping: 1 });
    console.log(
      "Pinged your deployment. You successfully connected to MongoDB!",
    );
  } finally {
    // Ensures that the client will close when you finish/error
    //await client.close();
  }
}
run().catch(console.dir);

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

const { z } = require("zod");

const vehicleSchema = z
  .object({
    vehicleType: z.enum(["car", "bike"]),

    brand: z.string().trim().min(2).max(50),
    model: z.string().trim().min(1).max(50),
    year: z.coerce.number().int().min(1990).max(new Date().getFullYear() + 1),

    description: z.string().trim().min(20).max(1000),

    images: z
      .array(z.string().url())
      .min(1, "At least one vehicle image is required")
      .max(8),

    fuelType: z.enum(["petrol", "diesel", "hybrid", "electric"]),

    transmission: z.enum(["automatic", "manual"]),

    seatingCapacity: z.coerce.number().int().min(1).max(8).optional(),

    engineCapacity: z.coerce.number().int().positive().optional(),

    pricePerDay: z.coerce.number().positive().max(1000000),

    location: z.object({
      city: z.string().trim().min(2).max(50),
      area: z.string().trim().min(2).max(100),
    }),

    withDriver: z.boolean().default(false),

    registrationNumber: z.string().trim().max(30).optional(),
  })
  .superRefine((data, ctx) => {
    if (data.vehicleType === "car" && !data.seatingCapacity) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["seatingCapacity"],
        message: "Seating capacity is required for cars",
      });
    }

    if (data.vehicleType === "bike" && !data.engineCapacity) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["engineCapacity"],
        message: "Engine capacity is required for bikes",
      });
    }
  });

module.exports = { vehicleSchema };
import { LoggingClient } from "../../sdk/typescript/src/client";

const client = new LoggingClient({
  baseUrl: process.env.LOGGING_BASE_URL ?? "http://localhost:8081",
  token: () => process.env.LOGGING_TOKEN ?? "",
  org: "org001",
  app: "example-app",
  env: "development",
  service: "api",
});

await client.info("node service started", { version: "0.1.0" });
await client.audit({
  eventType: "order.created",
  message: "Order created",
  attributes: { order_id: "ord_123" },
});
await client.flush();
console.log("EXAMPLE OK");

import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import type { AccessControl } from "./access-control.js";
import { AccessControlError } from "./access-control.js";
import { PrivacyError, type PrivacyService } from "./privacy.js";

const uuid = z.string().uuid();
const memberParams = z.object({ memberId: uuid });
const holdParams = z.object({ holdId: uuid });
const holdBody = z
  .object({ memberId: uuid, reason: z.string().min(10).max(1000) })
  .strict();

export function registerPrivacyRoutes(
  app: FastifyInstance,
  access: AccessControl,
  service: PrivacyService,
): void {
  const principal = (request: FastifyRequest) =>
    access.authenticate(
      request.headers.authorization,
      request.headers["x-stelloc-organization-id"] as string | undefined,
    );
  const handle = (
    error: unknown,
    request: FastifyRequest,
    reply: import("fastify").FastifyReply,
  ) => {
    if (error instanceof PrivacyError || error instanceof AccessControlError) {
      const status = error instanceof PrivacyError ? error.statusCode : 401;
      return reply.status(status).send({
        error: {
          code: error.code,
          message: error.message,
          requestId: request.id,
        },
      });
    }
    throw error;
  };

  app.post("/v1/privacy/requests", async (request, reply) => {
    const parsed = z
      .object({ type: z.enum(["export", "delete"]) })
      .strict()
      .safeParse(request.body);
    if (!parsed.success)
      return reply
        .status(400)
        .send({ error: { code: "INVALID_REQUEST", message: "Malformed privacy request", requestId: request.id } });
    try {
      const id = await service.submitRequest(
        await principal(request),
        parsed.data.type,
      );
      return reply.status(201).send({ id, status: "pending" });
    } catch (error) {
      return handle(error, request, reply);
    }
  });
  app.get("/v1/privacy/requests", async (request, reply) => {
    try {
      return { requests: await service.listRequests(await principal(request)) };
    } catch (error) {
      return handle(error, request, reply);
    }
  });
  app.patch("/v1/privacy/requests/:requestId", async (request, reply) => {
    const params = z.object({ requestId: uuid }).safeParse(request.params);
    const body = z
      .object({
        ownerMemberId: uuid,
        status: z.enum(["in_review", "completed", "rejected"]),
        evidenceUrl: z.string().url().optional(),
      })
      .strict()
      .safeParse(request.body);
    if (!params.success || !body.success)
      return reply
        .status(400)
        .send({ error: { code: "INVALID_REQUEST", message: "Malformed privacy request", requestId: request.id } });
    try {
      await service.processRequest(await principal(request), {
        requestId: params.data.requestId,
        ...body.data,
      });
      return reply.status(204).send();
    } catch (error) {
      return handle(error, request, reply);
    }
  });

  app.get("/v1/privacy/export", async (request, reply) => {
    try {
      reply.header("Cache-Control", "no-store");
      return await service.exportOrganization(await principal(request));
    } catch (error) {
      return handle(error, request, reply);
    }
  });
  app.post(
    "/v1/privacy/members/:memberId/anonymize",
    async (request, reply) => {
      const parsed = memberParams.safeParse(request.params);
      if (!parsed.success)
        return reply
          .status(400)
          .send({ error: { code: "INVALID_REQUEST", message: "Malformed privacy request", requestId: request.id } });
      try {
        await service.anonymizeMember(
          await principal(request),
          parsed.data.memberId,
        );
        return reply.status(204).send();
      } catch (error) {
        return handle(error, request, reply);
      }
    },
  );
  app.post("/v1/privacy/legal-holds", async (request, reply) => {
    const parsed = holdBody.safeParse(request.body);
    if (!parsed.success)
      return reply
        .status(400)
        .send({ error: { code: "INVALID_REQUEST", message: "Malformed privacy request", requestId: request.id } });
    try {
      const id = await service.addHold(
        await principal(request),
        parsed.data.memberId,
        parsed.data.reason,
      );
      return reply.status(201).send({ id });
    } catch (error) {
      return handle(error, request, reply);
    }
  });
  app.post(
    "/v1/privacy/legal-holds/:holdId/release",
    async (request, reply) => {
      const parsed = holdParams.safeParse(request.params);
      if (!parsed.success)
        return reply
          .status(400)
          .send({ error: { code: "INVALID_REQUEST", message: "Malformed privacy request", requestId: request.id } });
      try {
        await service.releaseHold(await principal(request), parsed.data.holdId);
        return reply.status(204).send();
      } catch (error) {
        return handle(error, request, reply);
      }
    },
  );
  app.post("/v1/privacy/retention/run", async (request, reply) => {
    try {
      return {
        purgedPrivacyOperations: await service.runRetention(
          await principal(request),
        ),
      };
    } catch (error) {
      return handle(error, request, reply);
    }
  });
}

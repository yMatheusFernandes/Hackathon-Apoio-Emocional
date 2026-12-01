import worker from "../../cloudflare/worker.js";

/**
 * Cloudflare Pages Function catch-all para rotas /api/*.
 * Reaproveita integralmente o handler de API em cloudflare/worker.js com o binding D1 (env.DB).
 */
export async function onRequest(context) {
  return worker.fetch(context.request, context.env);
}

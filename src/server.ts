import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { toolDescription, toolName } from "./brand.js";
import { CONNECTOR_NAME, CONNECTOR_TITLE, CONNECTOR_VERSION } from "./constants.js";
import { blockingInput, cacheInput, listsInput, queryInput, statsInput } from "./fields.js";
import { handleBlocking, handleCache, handleLists, handleQuery, handleStats } from "./handlers.js";
import { operationsForTool } from "./operations.js";
import type { Runtime } from "./runtime.js";
import {
  READ_ONLY_REMOTE,
  WRITE_DESTRUCTIVE,
  registerConnectorTool,
  type ToolAnnotations,
  type ToolContext,
} from "./tools.js";

const WRITE_REMOTE: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  openWorldHint: true,
  idempotentHint: false,
};

export function createServer(runtime: Runtime): McpServer {
  const server = new McpServer({
    name: CONNECTOR_NAME,
    title: CONNECTOR_TITLE,
    version: CONNECTOR_VERSION,
  });
  const ctx: ToolContext = { secrets: runtime.secrets, logger: runtime.logger };

  registerConnectorTool(
    server,
    {
      name: toolName("blocky_blocking"),
      description: toolDescription(
        "Read Blocky blocking status, or enable or disable blocking. disable accepts a Go duration (300s, 5m, 1h, 5m30s) and comma-separated groups. Omit both to disable every group until enable. Unknown groups are HTTP 400. enable and disable run only when confirm is true and BLOCKY_ALLOW_WRITES=true. Otherwise the tool returns a dry-run and sends nothing.",
      ),
      inputSchema: blockingInput,
      annotations: annotationsFor("blocky_blocking"),
      handler: (args) => handleBlocking(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("blocky_query"),
      description: toolDescription(
        "Run one DNS query through Blocky (POST /api/query). query is the name and type is a DNS type such as A or AAAA. This is a read: it does not change blocking, lists, or the cache. responseType BLOCKED means a denylist hit. The response is not obfuscated when log privacy is on.",
      ),
      inputSchema: queryInput,
      annotations: annotationsFor("blocky_query"),
      handler: (args) => handleQuery(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("blocky_lists"),
      description: toolDescription(
        "Reload every Blocky denylist and allowlist (POST /api/lists/refresh). A download failure is HTTP 500 with a plain-text body. The reload runs only when confirm is true and BLOCKY_ALLOW_WRITES=true. Otherwise the tool returns a dry-run and sends nothing.",
      ),
      inputSchema: listsInput,
      annotations: annotationsFor("blocky_lists"),
      handler: (args) => handleLists(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("blocky_cache"),
      description: toolDescription(
        "Clear Blocky's DNS response cache (POST /api/cache/flush). The flush runs only when confirm is true and BLOCKY_ALLOW_WRITES=true. Otherwise the tool returns a dry-run and sends nothing.",
      ),
      inputSchema: cacheInput,
      annotations: annotationsFor("blocky_cache"),
      handler: (args) => handleCache(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("blocky_stats"),
      description: toolDescription(
        "Read in-memory DNS statistics for the rolling 24h window (GET /api/stats). Timestamps are UTC. When statistics.enable is false, Blocky returns HTTP 503 with the plain text 'statistics are disabled'. This tool does not read Prometheus. Reads only.",
      ),
      inputSchema: statsInput,
      annotations: annotationsFor("blocky_stats"),
      handler: (args) => handleStats(runtime, args),
    },
    ctx,
  );
  return server;
}

function annotationsFor(name: string): ToolAnnotations {
  const operations = operationsForTool(name);
  if (operations.some((operation) => operation.destructive)) return WRITE_DESTRUCTIVE;
  if (operations.some((operation) => operation.write)) return WRITE_REMOTE;
  return READ_ONLY_REMOTE;
}

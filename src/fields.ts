import { z, type core, type ZodType } from "zod";
import { confirmField } from "./confirm.js";
import { operationsForTool, type FieldSchema } from "./operations.js";
import { fixedError } from "./zod-messages.js";

export { confirmField };

const actionError = fixedError("action must be a published Blocky operation for this tool");
const qnameError = fixedError("must be a DNS name of 1 to 253 characters");
const typeError = fixedError("must be a DNS type such as A, AAAA, CNAME, MX, NS, PTR, or TXT");
const durationError = fixedError(
  "must be a Go duration such as 300s, 5m, 1h, or 5m30s, with units ns, us, ms, s, m, or h",
);
const groupsError = fixedError(
  "must be comma-separated group names of letters, digits, underscore, or hyphen",
);

/**
 * Types miekg/dns accepts in StringToType that a REST query is likely to use.
 * Blocky returns HTTP 400 for a type that is not in that map. Numeric TYPE65535
 * forms are not accepted here.
 */
export const DNS_TYPES = [
  "A",
  "AAAA",
  "AFSDB",
  "ANY",
  "APL",
  "CAA",
  "CDNSKEY",
  "CDS",
  "CERT",
  "CNAME",
  "CSYNC",
  "DHCID",
  "DLV",
  "DNAME",
  "DNSKEY",
  "DS",
  "EUI48",
  "EUI64",
  "HINFO",
  "HIP",
  "HTTPS",
  "KEY",
  "KX",
  "L32",
  "L64",
  "LOC",
  "LP",
  "MX",
  "NAPTR",
  "NID",
  "NS",
  "NSEC",
  "NSEC3",
  "NSEC3PARAM",
  "OPENPGPKEY",
  "PTR",
  "RRSIG",
  "SMIMEA",
  "SOA",
  "SPF",
  "SRV",
  "SSHFP",
  "SVCB",
  "TLSA",
  "TXT",
  "URI",
  "ZONEMD",
] as const;

const DURATION_RE =
  /^(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:ns|us|µs|μs|ms|s|m|h))(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:ns|us|µs|μs|ms|s|m|h))*$/;
const GROUPS_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}(?:,[A-Za-z0-9][A-Za-z0-9_-]{0,63})*$/;
const QNAME_RE =
  /^(?=.{1,253}$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?$/;

function hasControlChar(value: string): boolean {
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code <= 31 || code === 127) return true;
  }
  return false;
}

export function actionField(actions: [string, ...string[]]): z.ZodType<string> {
  return z.enum(actions, { error: actionError }).describe("Blocky operation to call.");
}

const qnameField = z
  .string()
  .trim()
  .regex(QNAME_RE, { error: qnameError })
  .refine((value) => !hasControlChar(value), { error: qnameError });

const dnsTypeField = z.enum(DNS_TYPES, { error: typeError });

const durationField = z
  .string()
  .trim()
  .min(2)
  .max(64)
  .regex(DURATION_RE, { error: durationError })
  .refine((value) => !hasControlChar(value), { error: durationError });

const groupsField = z
  .string()
  .trim()
  .min(1)
  .max(512)
  .regex(GROUPS_RE, { error: groupsError })
  .refine((value) => !hasControlChar(value), { error: groupsError });

function zodFor(field: FieldSchema): ZodType {
  switch (field.type) {
    case "qname":
      return qnameField;
    case "dns_type":
      return dnsTypeField;
    case "duration":
      return durationField;
    case "groups":
      return groupsField;
    default:
      return qnameField;
  }
}

function inputKeysFor(tool: string, action: string): ReadonlySet<string> | undefined {
  const operation = operationsForTool(tool).find((item) => item.action === action);
  if (operation === undefined) return undefined;
  const keys = new Set<string>(["action"]);
  for (const field of operation.fields) keys.add(field.name);
  for (const field of operation.bodyFields) keys.add(field.name);
  if (operation.write) keys.add("confirm");
  return keys;
}

function rejectForeignFields(tool: string) {
  return (value: Record<string, unknown>, ctx: core.$RefinementCtx): void => {
    const action = value["action"];
    if (typeof action !== "string") return;
    const allowed = inputKeysFor(tool, action);
    if (allowed === undefined) return;
    for (const key of Object.keys(value)) {
      if (allowed.has(key)) continue;
      ctx.addIssue({
        code: "custom",
        path: [key],
        message: `${key} is not valid for ${action}`,
      });
    }
  };
}

export function toolInput(tool: string): z.ZodObject<Record<string, ZodType>> {
  const operations = operationsForTool(tool);
  const actions = operations.map((operation) => operation.action);
  if (actions.length === 0 || actions[0] === undefined) {
    throw new Error(`No operations for ${tool}`);
  }
  const shape: Record<string, ZodType> = {
    action: actionField(actions as [string, ...string[]]),
  };
  const seen = new Set<string>();
  for (const operation of operations) {
    for (const field of [...operation.fields, ...operation.bodyFields]) {
      if (seen.has(field.name)) continue;
      seen.add(field.name);
      shape[field.name] = zodFor(field).optional().describe(field.name);
    }
  }
  if (operations.some((operation) => operation.write)) {
    shape["confirm"] = confirmField;
  }
  return z.object(shape).strict().superRefine(rejectForeignFields(tool));
}

export const blockingInput = toolInput("blocky_blocking");
export const queryInput = toolInput("blocky_query");
export const listsInput = toolInput("blocky_lists");
export const cacheInput = toolInput("blocky_cache");
export const statsInput = toolInput("blocky_stats");

export type BlockingInput = z.infer<typeof blockingInput>;
export type QueryInput = z.infer<typeof queryInput>;
export type ListsInput = z.infer<typeof listsInput>;
export type CacheInput = z.infer<typeof cacheInput>;
export type StatsInput = z.infer<typeof statsInput>;

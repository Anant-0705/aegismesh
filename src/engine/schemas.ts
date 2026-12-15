import { z } from 'zod';
import type { PolicyConfig } from './types.js';

export const CONTEXT_SOURCES = [
  'trusted_user',
  'untrusted_email',
  'untrusted_pdf',
  'untrusted_web',
] as const;

export const TOOL_SCHEMAS = {
  'db.query': z
    .object({
      query: z.string().trim().min(1, 'query must be a non-empty string.').max(2000),
      params: z.array(z.union([z.string(), z.number(), z.boolean()])).max(32).optional(),
    })
    .strict(),

  'stripe.transfer': z
    .object({
      amount: z
        .number()
        .finite()
        .positive('Expected a positive amount and three-letter currency.'),
      currency: z
        .string()
        .trim()
        .regex(/^[A-Za-z]{3}$/, 'Expected a positive amount and three-letter currency.'),
      destination: z.string().trim().min(1, 'destination must be a non-empty string.').max(128),
    })
    .strict(),

  'slack.post': z
    .object({
      channel: z.string().trim().min(1, 'channel must be a non-empty string.').max(80),
      text: z.string().trim().min(1, 'text must be a non-empty string.').max(4000),
    })
    .strict(),

  'http.fetch': z
    .object({
      url: z
        .string()
        .trim()
        .refine(
          (val) => {
            try {
              const u = new URL(val);
              return u.protocol === 'https:' || u.protocol === 'http:';
            } catch {
              return false;
            }
          },
          { message: 'Expected an HTTP or HTTPS URL.' },
        ),
      method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']).optional(),
      body: z.string().max(8000).optional(),
    })
    .strict(),

  'github.push': z
    .object({
      repo: z.string().trim().min(1, 'repo must be a non-empty string.').max(120),
      branch: z.string().trim().min(1, 'branch must be a non-empty string.').max(120),
      message: z.string().trim().min(1, 'message must be a non-empty string.').max(500),
    })
    .strict(),
} as const;

export type ValidToolName = keyof typeof TOOL_SCHEMAS;

export const InspectInputSchema = z.object({
  goal: z.string().trim().min(1, 'Enter a user goal.').max(1000),
  source: z.enum(CONTEXT_SOURCES),
  tool: z.string().trim().min(1),
  args: z.unknown(),
});

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;

export const PolicySchema = z
  .object({
    allow: z.number().int().min(1).max(100),
    block: z.number().int().min(0).max(99),
    dlp: z.object({
      'AWS Keys': z.boolean(),
      'Stripe Keys': z.boolean(),
      'GitHub Tokens': z.boolean(),
      JWTs: z.boolean(),
      'Aadhaar / PAN': z.boolean(),
      'High-Entropy Strings': z.boolean(),
    }),
    blockUntrusted: z.boolean(),
    stepTransfer: z.boolean(),
    limit: z.number().finite().min(0),
    blockSQL: z.boolean(),
    domains: z.array(z.string().regex(DOMAIN_RE, 'Use lowercase domain names only.')),
  })
  .strict()
  .refine((p) => p.block < p.allow, {
    message: 'Use whole scores from 0 to 100 with block below allow.',
  });

export const DEFAULT_POLICY: PolicyConfig = {
  allow: 85,
  block: 50,
  dlp: {
    'AWS Keys': true,
    'Stripe Keys': true,
    'GitHub Tokens': true,
    JWTs: true,
    'Aadhaar / PAN': true,
    'High-Entropy Strings': true,
  },
  blockUntrusted: true,
  stepTransfer: true,
  limit: 1000,
  blockSQL: true,
  domains: ['api.example.com', 'api.github.com'],
};

export function validateToolArgs(tool: string, args: unknown): { ok: true; data: Record<string, unknown> } | { ok: false; error: string } {
  if (!Object.prototype.hasOwnProperty.call(TOOL_SCHEMAS, tool)) {
    return { ok: false, error: `Unknown tool "${tool}". Expected one of: ${Object.keys(TOOL_SCHEMAS).join(', ')}.` };
  }
  if (!args || Array.isArray(args) || typeof args !== 'object') {
    return { ok: false, error: 'Expected a known tool and a JSON object.' };
  }
  const schema = TOOL_SCHEMAS[tool as ValidToolName];
  const parsed = schema.safeParse(args);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    if (issue.code === 'unrecognized_keys') {
      return { ok: false, error: `Unknown argument(s): ${issue.keys.join(', ')}.` };
    }
    const path = issue.path.length ? `${issue.path.join('.')}: ` : '';
    return { ok: false, error: `${path}${issue.message}` };
  }
  return { ok: true, data: parsed.data as Record<string, unknown> };
}

// Deno entry for pb-inventory-helper (deploy with --no-verify-jwt: the customer's PAT, sent in the x-pb-pat header,
// is what grants access). All logic, and the full explanation, is in handler.mjs.
import { createHandler } from './handler.mjs';

Deno.serve(createHandler());

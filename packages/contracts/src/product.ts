/*
 * The product's identity, written once (ADR-098).
 *
 * The server, the page, the build and the tooling read the name from here.
 * The web manifest, which cannot import it, is held to it by
 * test/product-naming.test.js. An identifier that outlived the product's
 * earlier name -- a signed format, a hash domain, a header a receiver reads,
 * a path in a customer's repository -- keeps that name, and
 * config/legacy-names.json lists each one with its reason.
 */

/* Version 2 is ADR-109's casing of the name; version 1 cased it as ADR-098 did. */
export const PRODUCT_CONTRACT_VERSION = 2;

/* The product's name, as a reader sees it. */
export const PRODUCT_NAME = 'Nebulavisory';
/* The same name in lower case, where nothing else fits: a protocol agent, a fallback author, a download's file name. */
export const PRODUCT_SLUG = 'nebulavisory';

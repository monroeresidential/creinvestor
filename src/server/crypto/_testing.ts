/**
 * Deterministic test-vector helpers ONLY.
 * MUST NEVER be imported by production code under `src/` (enforced by test/crypto.test.ts).
 */
export { encryptFieldCore as _encryptFieldWithNonce } from "./field";
export {
  encryptDocumentStreamCore as _encryptDocumentStreamWithNoncePrefix,
  wrapDocumentDekCore as _wrapDocumentDekWithNonce,
} from "./document";

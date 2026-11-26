export type CryptoErrorCode =
  | "INVALID_KEY"
  | "UNKNOWN_KEY_VERSION"
  | "AUTH_FAILED"
  | "INVALID_FORMAT"
  | "SIZE_MISMATCH"
  | "INVALID_PARAMETER";

export class CryptoError extends Error {
  readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "CryptoError";
    this.code = code;
  }
}

export class CryptoKeyError extends CryptoError {
  constructor(code: "INVALID_KEY" | "UNKNOWN_KEY_VERSION", message: string) {
    super(code, message);
    this.name = "CryptoKeyError";
  }
}

export class CryptoAuthError extends CryptoError {
  constructor(message: string, options?: ErrorOptions) {
    super("AUTH_FAILED", message, options);
    this.name = "CryptoAuthError";
  }
}

export class CryptoFormatError extends CryptoError {
  constructor(message: string) {
    super("INVALID_FORMAT", message);
    this.name = "CryptoFormatError";
  }
}

export class CryptoSizeMismatchError extends CryptoError {
  constructor(message: string) {
    super("SIZE_MISMATCH", message);
    this.name = "CryptoSizeMismatchError";
  }
}

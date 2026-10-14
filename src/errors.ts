export type ErrorCode =
  | "VALIDATION"
  | "NOT_FOUND"
  | "CONFLICT"
  | "CORRUPTION"
  | "CONFIG"
  | "UNAUTHORIZED"
  | "UNTRUSTED"
  | "REPLAY"
  | "STALE"
  | "TAMPER"
  | "DECRYPT"
  | "KEYCONFLICT";

const HTTP_STATUS: Record<ErrorCode, number> = {
  VALIDATION: 400,
  NOT_FOUND: 404,
  CONFLICT: 409,
  CORRUPTION: 500,
  CONFIG: 500,
  UNAUTHORIZED: 401,
  UNTRUSTED: 401,
  REPLAY: 409,
  STALE: 400,
  TAMPER: 401,
  DECRYPT: 401,
  KEYCONFLICT: 409,
};

export class ProtocolError extends Error {
  readonly code: ErrorCode;
  readonly httpStatus: number;

  constructor(code: ErrorCode, message: string) {
    super(message);
    this.name = "ProtocolError";
    this.code = code;
    this.httpStatus = HTTP_STATUS[code];
  }

  static isProtocolError(value: unknown): value is ProtocolError {
    return value instanceof ProtocolError;
  }
}

export function httpStatusFor(code: ErrorCode): number {
  return HTTP_STATUS[code];
}

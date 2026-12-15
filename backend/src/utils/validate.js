/**
 * backend/src/utils/validate.js
 * ----------------------------------------------------------------------------
 * Small input-validation helpers (instead of a validation library) and an
 * HttpError class whose status code is used by the error middleware.
 * ----------------------------------------------------------------------------
 */
'use strict';

/** HttpError – throw this from a route to send a specific status + message. */
class HttpError extends Error {
  constructor(status, message, details) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

/**
 * str(value, {field, min, max, required})
 * Validates and trims a string field.
 * @returns {string} the trimmed string ('' if optional and missing)
 */
function str(value, { field, min = 0, max = 10000, required = false } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new HttpError(400, `${field} is required`);
    return '';
  }
  if (typeof value !== 'string') throw new HttpError(400, `${field} must be text`);
  const v = value.trim();
  if (v.length < min) throw new HttpError(400, `${field} must be at least ${min} characters`);
  if (v.length > max) throw new HttpError(400, `${field} must be at most ${max} characters`);
  return v;
}

/** email(value) – validates an e-mail address and lower-cases it. */
function email(value) {
  const v = str(value, { field: 'email', required: true, max: 254 }).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) throw new HttpError(400, 'Please enter a valid email address');
  return v;
}

/** oneOf(value, allowed, field, fallback) – value must be in the allowed list. */
function oneOf(value, allowed, field, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  if (!allowed.includes(value)) throw new HttpError(400, `${field} must be one of: ${allowed.join(', ')}`);
  return value;
}

/** int(value, {min,max,fallback}) – parses an integer query parameter. */
function int(value, { min = 0, max = Number.MAX_SAFE_INTEGER, fallback = 0 } = {}) {
  const n = parseInt(value, 10);
  if (Number.isNaN(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

module.exports = { HttpError, str, email, oneOf, int };

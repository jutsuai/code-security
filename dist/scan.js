// apps/github-scan-action/src/scanJob.ts
var import_node_fs6 = require("node:fs");
var import_node_os = require("node:os");
var import_node_path3 = require("node:path");

// packages/github/src/scan/seal.ts
var import_node_crypto = require("node:crypto");
var SEAL_VERSION = 1;
var INFO = "jutsu-code-scan-report-v1";
var KID_BYTES = 8;
var PUBLIC_BYTES = 32;
var NONCE_BYTES = 12;
var TAG_BYTES = 16;
var SEAL_OVERHEAD_BYTES = 1 + KID_BYTES + PUBLIC_BYTES + NONCE_BYTES + TAG_BYTES;
var SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
var PUBLIC_KEY_B64 = /^[A-Za-z0-9+/]{43}=$/;
function isAllZero(bytes) {
  return bytes.every((b) => b === 0);
}
function kidOf(rawPublic) {
  return import_node_crypto.createHash("sha256").update(rawPublic).digest().subarray(0, KID_BYTES).toString("hex");
}
function rawPublicOf(key) {
  return Buffer.from(key.export({ format: "der", type: "spki" })).subarray(-PUBLIC_BYTES);
}
function parseReportPublicKey(b64) {
  if (typeof b64 !== "string" || !PUBLIC_KEY_B64.test(b64))
    return null;
  const raw = Buffer.from(b64, "base64");
  if (raw.length !== PUBLIC_BYTES || raw.toString("base64") !== b64)
    return null;
  try {
    const key = import_node_crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: "der", type: "spki" });
    const probe = import_node_crypto.diffieHellman({ privateKey: import_node_crypto.generateKeyPairSync("x25519").privateKey, publicKey: key });
    if (isAllZero(probe))
      return null;
    return { raw, kid: kidOf(raw), key };
  } catch {
    return null;
  }
}
function sealAad(run) {
  return `${run.repositoryId}:${run.runId}`;
}
function derive(shared, ephemeralPublic, recipientPublic) {
  if (shared.length !== 32 || isAllZero(shared))
    throw new Error("seal: a low-order public key");
  return Buffer.from(import_node_crypto.hkdfSync("sha256", shared, Buffer.concat([ephemeralPublic, recipientPublic]), INFO, 32));
}
function seal(plaintext, recipient, aad) {
  const ephemeral = import_node_crypto.generateKeyPairSync("x25519");
  const ephemeralPublic = rawPublicOf(ephemeral.publicKey);
  const key = derive(import_node_crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient.key }), ephemeralPublic, recipient.raw);
  const nonce = import_node_crypto.randomBytes(NONCE_BYTES);
  const cipher = import_node_crypto.createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([
    Buffer.from([SEAL_VERSION]),
    Buffer.from(recipient.kid, "hex"),
    ephemeralPublic,
    nonce,
    body,
    cipher.getAuthTag()
  ]);
}

// packages/github/src/scan/report.ts
var import_node_zlib = require("node:zlib");

// node_modules/zod/v4/core/util.js
function getEnumValues(entries) {
  const numericValues = Object.values(entries).filter((v) => typeof v === "number");
  const values = Object.entries(entries).filter(([k, _]) => numericValues.indexOf(+k) === -1).map(([_, v]) => v);
  return values;
}
function joinValues(array, separator = "|") {
  return array.map((val) => stringifyPrimitive(val)).join(separator);
}
function jsonStringifyReplacer(_, value) {
  if (typeof value === "bigint")
    return value.toString();
  return value;
}

class Cached {
  constructor(getter) {
    this._getter = getter;
    this._value = undefined;
  }
  get value() {
    const getter = this._getter;
    if (getter !== undefined) {
      this._value = getter();
      this._getter = undefined;
    }
    return this._value;
  }
}
function cached(getter) {
  return new Cached(getter);
}
function nullish(input) {
  return input === null || input === undefined;
}
function cleanRegex(source) {
  const start = source.startsWith("^") ? 1 : 0;
  const end = source.endsWith("$") ? source.length - 1 : source.length;
  return source.slice(start, end);
}
function floatSafeRemainder(val, step) {
  const ratio = val / step;
  const roundedRatio = Math.round(ratio);
  const tolerance = 4 * Number.EPSILON * Math.max(Math.abs(ratio), 1);
  if (Math.abs(ratio - roundedRatio) < tolerance)
    return 0;
  return ratio - roundedRatio;
}
function assignProp(target, prop, value) {
  Object.defineProperty(target, prop, {
    value,
    writable: true,
    enumerable: true,
    configurable: true
  });
}
function rawShape(def) {
  const desc = Object.getOwnPropertyDescriptor(def, "shape");
  return desc?.get ? desc.get.raw : desc?.value;
}
function sourceShape(schema) {
  return rawShape(schema._zod.def) ?? schema._zod.def.shape;
}
function deferProp(target, key, getter) {
  Object.defineProperty(target, key, {
    get() {
      const value = getter();
      assignProp(this, key, value);
      return value;
    },
    enumerable: true,
    configurable: true
  });
}
function putProp(target, key, value) {
  if (key in target)
    assignProp(target, key, value);
  else
    target[key] = value;
}
function mirrorShape(target, source, keys, wrap) {
  const raw = sourceShape(source);
  for (const key of keys) {
    const desc = Object.getOwnPropertyDescriptor(raw, key);
    if (!desc.enumerable)
      continue;
    if (desc.get) {
      deferProp(target, key, () => {
        const value = source._zod.def.shape[key];
        return wrap ? wrap(value, key) : value;
      });
    } else
      putProp(target, key, wrap ? wrap(desc.value, key) : desc.value);
  }
}
function mirrorProps(target, source) {
  for (const key of Reflect.ownKeys(source)) {
    const desc = Object.getOwnPropertyDescriptor(source, key);
    if (!desc.enumerable)
      continue;
    if (desc.get)
      deferProp(target, key, () => source[key]);
    else
      putProp(target, key, desc.value);
  }
}
function mergeDefs(...defs) {
  const mergedDescriptors = {};
  for (const def of defs) {
    const descriptors = Object.getOwnPropertyDescriptors(def);
    Object.assign(mergedDescriptors, descriptors);
  }
  return Object.defineProperties({}, mergedDescriptors);
}
function esc(str) {
  return JSON.stringify(str);
}
function slugify(input) {
  return input.toLowerCase().trim().replace(/[^\w\s-]/g, "").replace(/[\s_-]+/g, "-").replace(/^-+|-+$/g, "");
}
var captureStackTrace = "captureStackTrace" in Error ? Error.captureStackTrace : (..._args) => {};
function isObject(data) {
  return typeof data === "object" && data !== null && !Array.isArray(data);
}
var allowsEval = /* @__PURE__ */ cached(() => {
  if (globalConfig.jitless) {
    return false;
  }
  if (typeof navigator !== "undefined" && navigator?.userAgent?.includes("Cloudflare")) {
    return false;
  }
  try {
    const F = Function;
    new F("");
    return true;
  } catch (_) {
    return false;
  }
});
function isPlainObject(o) {
  if (isObject(o) === false)
    return false;
  const ctor = o.constructor;
  if (ctor === undefined)
    return true;
  if (typeof ctor !== "function")
    return true;
  const prot = ctor.prototype;
  if (isObject(prot) === false)
    return false;
  if (Object.prototype.hasOwnProperty.call(prot, "isPrototypeOf") === false) {
    return false;
  }
  return true;
}
function shallowClone(o) {
  if (isPlainObject(o))
    return { ...o };
  if (Array.isArray(o))
    return [...o];
  if (o instanceof Map)
    return new Map(o);
  if (o instanceof Set)
    return new Set(o);
  return o;
}
var propertyKeyTypes = /* @__PURE__ */ new Set(["string", "number", "symbol"]);
function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function clone(inst, def, params) {
  const cl = new inst._zod.constr(def ?? inst._zod.def);
  if (!def || params?.parent)
    cl._zod.parent = inst;
  return cl;
}
function normalizeParams(_params) {
  const params = _params;
  if (!params)
    return {};
  if (typeof params === "string")
    return { error: () => params };
  if (params?.message !== undefined) {
    if (params?.error !== undefined)
      throw new Error("Cannot specify both `message` and `error` params");
    params.error = params.message;
  }
  delete params.message;
  if (typeof params.error === "string")
    return { ...params, error: () => params.error };
  return params;
}
function stringifyPrimitive(value) {
  if (typeof value === "bigint")
    return value.toString() + "n";
  if (typeof value === "string")
    return `"${value}"`;
  return `${value}`;
}
function optionalKeys(shape) {
  return Object.keys(shape).filter((k) => {
    return shape[k]._zod.optin !== undefined && shape[k]._zod.optout === "optional";
  });
}
var NUMBER_FORMAT_RANGES = /* @__PURE__ */ (() => ({
  safeint: [Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER],
  int32: [-2147483648, 2147483647],
  uint32: [0, 4294967295],
  float32: [-340282346638528860000000000000000000000, 340282346638528860000000000000000000000],
  float64: [-Number.MAX_VALUE, Number.MAX_VALUE]
}))();
var BIGINT_FORMAT_RANGES = {
  int64: [/* @__PURE__ */ BigInt("-9223372036854775808"), /* @__PURE__ */ BigInt("9223372036854775807")],
  uint64: [/* @__PURE__ */ BigInt(0), /* @__PURE__ */ BigInt("18446744073709551615")]
};
function pick(schema, mask) {
  const currDef = schema._zod.def;
  const checks = currDef.checks;
  const hasChecks = checks && checks.length > 0;
  if (hasChecks) {
    throw new Error(".pick() cannot be used on object schemas containing refinements");
  }
  const newShape = {};
  mirrorShape(newShape, schema, maskedKeys(schema, mask));
  return clone(schema, mergeDefs(currDef, { shape: newShape, checks: [] }));
}
function maskedKeys(schema, mask) {
  const raw = sourceShape(schema);
  const keys = [];
  for (const key of Reflect.ownKeys(mask)) {
    if (!Object.getOwnPropertyDescriptor(raw, key)?.enumerable) {
      throw new Error(`Unrecognized key: "${String(key)}"`);
    }
    if (mask[key])
      keys.push(key);
  }
  return keys;
}
function omit(schema, mask) {
  const currDef = schema._zod.def;
  const checks = currDef.checks;
  const hasChecks = checks && checks.length > 0;
  if (hasChecks) {
    throw new Error(".omit() cannot be used on object schemas containing refinements");
  }
  const omitted = new Set(maskedKeys(schema, mask));
  const newShape = {};
  mirrorShape(newShape, schema, Reflect.ownKeys(sourceShape(schema)).filter((key) => !omitted.has(key)));
  return clone(schema, mergeDefs(currDef, { shape: newShape, checks: [] }));
}
function extend(schema, shape) {
  if (!isPlainObject(shape)) {
    throw new Error("Invalid input to extend: expected a plain object");
  }
  const checks = schema._zod.def.checks;
  const hasChecks = checks && checks.length > 0;
  if (hasChecks) {
    const existingShape = sourceShape(schema);
    for (const key of Reflect.ownKeys(shape)) {
      if (Object.getOwnPropertyDescriptor(existingShape, key) !== undefined) {
        throw new Error("Cannot overwrite keys on object schemas containing refinements. Use `.safeExtend()` instead.");
      }
    }
  }
  return clone(schema, mergeDefs(schema._zod.def, { shape: extended(schema, shape) }));
}
function extended(schema, shape) {
  const newShape = {};
  mirrorShape(newShape, schema, Reflect.ownKeys(sourceShape(schema)));
  mirrorProps(newShape, shape);
  return newShape;
}
function safeExtend(schema, shape) {
  if (!isPlainObject(shape)) {
    throw new Error("Invalid input to safeExtend: expected a plain object");
  }
  return clone(schema, mergeDefs(schema._zod.def, { shape: extended(schema, shape) }));
}
function merge(a, b) {
  if (!b?._zod?.def) {
    throw new Error("Invalid input to merge: expected an object schema. To merge a plain shape, use `.extend()`.");
  }
  if (a._zod.def.checks?.length) {
    throw new Error(".merge() cannot be used on object schemas containing refinements. Use .safeExtend() instead.");
  }
  const newShape = {};
  mirrorShape(newShape, a, Reflect.ownKeys(sourceShape(a)));
  mirrorShape(newShape, b, Reflect.ownKeys(sourceShape(b)));
  const def = mergeDefs(a._zod.def, {
    shape: newShape,
    get catchall() {
      return b._zod.def.catchall;
    },
    checks: b._zod.def.checks ?? []
  });
  return clone(a, def);
}
function partial(Class, schema, mask, name = "partial") {
  const currDef = schema._zod.def;
  const checks = currDef.checks;
  const hasChecks = checks && checks.length > 0;
  if (hasChecks) {
    throw new Error(`.${name}() cannot be used on object schemas containing refinements`);
  }
  const selected = mask ? new Set(maskedKeys(schema, mask)) : undefined;
  const newShape = {};
  mirrorShape(newShape, schema, Reflect.ownKeys(sourceShape(schema)), Class && ((value, key) => selected && !selected.has(key) ? value : new Class({ type: "optional", innerType: value })));
  return clone(schema, mergeDefs(schema._zod.def, { shape: newShape, checks: [] }));
}
function required(Class, schema, mask) {
  const selected = mask ? new Set(maskedKeys(schema, mask)) : undefined;
  const newShape = {};
  mirrorShape(newShape, schema, Reflect.ownKeys(sourceShape(schema)), (value, key) => selected && !selected.has(key) ? value : new Class({ type: "nonoptional", innerType: value }));
  return clone(schema, mergeDefs(schema._zod.def, { shape: newShape }));
}
function aborted(x, startIndex = 0) {
  if (x.aborted === true)
    return true;
  for (let i = startIndex;i < x.issues.length; i++) {
    if (x.issues[i]?.continue !== true) {
      return true;
    }
  }
  return false;
}
function explicitlyAborted(x, startIndex = 0) {
  if (x.aborted === true)
    return true;
  for (let i = startIndex;i < x.issues.length; i++) {
    if (x.issues[i]?.continue === false) {
      return true;
    }
  }
  return false;
}
function prefixIssues(path, issues) {
  return issues.map((iss) => {
    var _a;
    (_a = iss).path ?? (_a.path = []);
    iss.path.unshift(path);
    return iss;
  });
}
function unwrapMessage(message) {
  return typeof message === "string" ? message : message?.message;
}
function sizeCaps(defChecks) {
  const caps = [];
  for (const ch of defChecks ?? []) {
    const d = ch._zod.def;
    if (!/_(length|size)$|_equals$/.test(d.check))
      break;
    const max = d.maximum ?? d.length ?? d.size;
    if (max >= 0)
      caps.push([max, ch]);
  }
  return caps;
}
function attachSchema(issues, start, inst) {
  var _a;
  for (let i = start;i < issues.length; i++) {
    (_a = issues[i]).schema ?? (_a.schema = inst);
  }
}
function finalizeIssue(iss, ctx, config) {
  var _a;
  const traits = iss.inst?._zod?.traits;
  if (traits?.has("$ZodType")) {
    if (traits.has("$ZodCheck"))
      (_a = iss).schema ?? (_a.schema = iss.inst);
    else
      iss.schema = iss.inst;
  }
  const schemaError = iss.schema !== iss.inst ? iss.schema?._zod.def?.error : undefined;
  const message = iss.message ? iss.message : unwrapMessage(iss.inst?._zod.def?.error?.(iss)) ?? unwrapMessage(schemaError?.(iss)) ?? unwrapMessage(ctx?.error?.(iss)) ?? unwrapMessage(config.customError?.(iss)) ?? unwrapMessage(config.localeError?.(iss)) ?? "Invalid input";
  const full = {};
  for (const k of Object.keys(iss)) {
    if (k === "inst" || k === "schema" || k === "continue" || k === "input" || k === "__proto__")
      continue;
    full[k] = iss[k];
  }
  full.path ?? (full.path = []);
  full.message = message;
  if (ctx?.reportInput) {
    full.input = iss.input;
  }
  return full;
}
var highSurrogate = /[\uD800-\uDBFF]/;
function codePointLength(str) {
  const units = str.length;
  if (!highSurrogate.test(str))
    return units;
  let count = units;
  for (let i = 0;i < units - 1; i++) {
    if ((str.charCodeAt(i) & 64512) === 55296 && (str.charCodeAt(i + 1) & 64512) === 56320) {
      count--;
      i++;
    }
  }
  return count;
}
function getLengthableOrigin(input) {
  if (Array.isArray(input))
    return "array";
  if (typeof input === "string")
    return "string";
  return "unknown";
}
function parsedType(data) {
  const t = typeof data;
  switch (t) {
    case "number": {
      return Number.isNaN(data) ? "nan" : "number";
    }
    case "object": {
      if (data === null) {
        return "null";
      }
      if (Array.isArray(data)) {
        return "array";
      }
      const obj = data;
      if (obj && Object.getPrototypeOf(obj) !== Object.prototype && "constructor" in obj && obj.constructor) {
        return obj.constructor.name;
      }
    }
  }
  return t;
}
function issue(...args) {
  const [iss, input, inst] = args;
  if (typeof iss === "string") {
    return {
      message: iss,
      code: "custom",
      input,
      inst
    };
  }
  return { ...iss };
}
function members(proto, table) {
  for (const key in table) {
    const desc = Object.getOwnPropertyDescriptor(table, key);
    if (desc.get)
      Object.defineProperty(proto, key, { ...desc, enumerable: false });
    else
      defineBound(proto, key, desc.value);
  }
}
function own(inst, key, value, enumerable = true) {
  Object.defineProperty(inst, key, { configurable: true, writable: true, enumerable, value });
  return value;
}
function hide(inst, key, value) {
  return own(inst, key, value, false);
}
function derived(computes, table) {
  for (const key in computes) {
    const compute = computes[key];
    Object.defineProperty(table, key, {
      configurable: true,
      enumerable: true,
      get() {
        return own(this, key, compute(this));
      },
      set(value) {
        own(this, key, value);
      }
    });
  }
  return table;
}
function defineBound(proto, key, fn) {
  Object.defineProperty(proto, key, {
    configurable: true,
    get() {
      return this == null ? fn : own(this, key, fn.bind(this));
    },
    set(value) {
      own(this, key, value);
    }
  });
}
function claim(inst, sentinel) {
  const proto = Object.getPrototypeOf(inst);
  return sentinel in proto ? undefined : proto;
}
var installing;
var broke = false;
var breaker = {
  configurable: true,
  get() {
    broke = true;
    return;
  }
};
function defineLazyInternal(inst, key, compute) {
  const proto = Object.getPrototypeOf(inst._zod);
  if (key in proto && installing !== inst._zod) {
    installing = undefined;
    return;
  }
  installing = inst._zod;
  Object.defineProperty(proto, key, {
    configurable: true,
    get() {
      Object.defineProperty(this, key, breaker);
      const outer = broke;
      broke = false;
      try {
        const value = compute(this);
        if (broke)
          delete this[key];
        else
          Object.defineProperty(this, key, { configurable: true, writable: true, value });
        broke = broke || outer;
        return value;
      } catch (err) {
        delete this[key];
        broke = broke || outer;
        throw err;
      }
    },
    set(value) {
      Object.defineProperty(this, key, { configurable: true, writable: true, value });
    }
  });
}
function installLazyProp(inst, key, make, enumerable) {
  const proto = claim(inst, key);
  if (!proto)
    return;
  Object.defineProperty(proto, key, {
    configurable: true,
    get() {
      const desc = { configurable: true, writable: true, enumerable, value: undefined };
      Object.defineProperty(this, key, desc);
      desc.value = make(this);
      Object.defineProperty(this, key, desc);
      return desc.value;
    },
    set(value) {
      Object.defineProperty(this, key, { configurable: true, writable: true, enumerable, value });
    }
  });
}
var CONSTANT_CATCH = "~constantCatch";
function constantCatch(value) {
  const fn = () => value;
  fn[CONSTANT_CATCH] = true;
  return fn;
}

// node_modules/zod/v4/core/core.js
var _a;
var _zodDesc = { value: undefined, enumerable: false };
var _E = "captureStackTrace" in Error ? Error : null;
function newError(Definition) {
  const E = _E;
  if (E) {
    const saved = E.stackTraceLimit;
    if (typeof saved === "number") {
      try {
        E.stackTraceLimit = 0;
      } catch {
        _E = null;
        return new Definition;
      }
      try {
        return new Definition;
      } finally {
        E.stackTraceLimit = saved;
      }
    }
  }
  return new Definition;
}
function $constructor(name, initializer, proto, params) {
  const zodProto = {};
  function Internals(def) {
    this.def = def;
    this.constr = _;
    this.traits = new Set;
  }
  Internals.prototype = zodProto;
  const protoMembers = proto;
  const initialized = protoMembers && new WeakSet;
  function init(inst, def) {
    if (!inst._zod) {
      _zodDesc.value = new Internals(def);
      try {
        Object.defineProperty(inst, "_zod", _zodDesc);
      } finally {
        _zodDesc.value = undefined;
      }
    } else if (inst._zod.traits.has(name)) {
      return;
    }
    inst._zod.traits.add(name);
    initializer(inst, def);
    if (initialized) {
      const own = Object.getPrototypeOf(inst);
      const ctorProto = inst._zod.constr.prototype;
      let up = own;
      while (up && up !== ctorProto)
        up = Object.getPrototypeOf(up);
      const target = up ?? own;
      if (!initialized.has(target)) {
        initialized.add(target);
        members(target, protoMembers);
      }
    }
    const proto = _.prototype;
    for (const k in proto) {
      if (!Object.prototype.hasOwnProperty.call(proto, k))
        continue;
      if (!(k in inst)) {
        inst[k] = proto[k].bind(inst);
      }
    }
  }
  const Parent = params?.Parent ?? Object;

  class Definition extends Parent {
  }
  Object.defineProperty(Definition, "name", { value: name });
  function _(def) {
    const inst = params?.Parent ? newError(Definition) : this;
    init(inst, def);
    const deferred = inst._zod.deferred;
    if (deferred) {
      for (const fn of deferred) {
        fn();
      }
      inst._zod.deferred = undefined;
    }
    const pp = globalThis.__zod_globalConfig?.postProcessor;
    if (pp)
      pp(inst);
    return inst;
  }
  Object.defineProperty(_, "init", { value: init });
  Object.defineProperty(_, Symbol.hasInstance, {
    value: (inst) => {
      if (params?.Parent && inst instanceof params.Parent)
        return true;
      return inst?._zod?.traits?.has(name);
    }
  });
  Object.defineProperty(_, "name", { value: name });
  return _;
}
class $ZodAsyncError extends Error {
  constructor() {
    super(`Encountered Promise during synchronous parse. Use .parseAsync() instead.`);
  }
}

class $ZodEncodeError extends Error {
  constructor(name) {
    super(`Encountered unidirectional transform during encode: ${name}`);
    this.name = "ZodEncodeError";
  }
}
(_a = globalThis).__zod_globalConfig ?? (_a.__zod_globalConfig = {});
var globalConfig = globalThis.__zod_globalConfig;
function config(newConfig) {
  if (newConfig)
    Object.assign(globalConfig, newConfig);
  return globalConfig;
}
// node_modules/zod/v4/core/errors.js
function _getMessage() {
  const internals = this._zod;
  internals.message ?? (internals.message = JSON.stringify(internals.def, jsonStringifyReplacer, 2));
  return internals.message;
}
function _setMessage(value) {
  this._zod.message = value;
}
var _messageDesc = {
  get: _getMessage,
  set: _setMessage,
  enumerable: true,
  configurable: true
};
var _issuesDesc = { value: undefined, enumerable: false };
var _installedToString = /* @__PURE__ */ new WeakSet([Object.prototype, Error.prototype]);
var initializer = (inst, def) => {
  inst.name = "$ZodError";
  _issuesDesc.value = def;
  Object.defineProperty(inst, "issues", _issuesDesc);
  _issuesDesc.value = undefined;
  Object.defineProperty(inst, "message", _messageDesc);
  const proto = Object.getPrototypeOf(inst);
  if (!_installedToString.has(proto)) {
    _installedToString.add(proto);
    Object.defineProperty(proto, "toString", {
      configurable: true,
      enumerable: false,
      get() {
        const value = () => this.message;
        Object.defineProperty(this, "toString", { value, configurable: true, writable: true });
        return value;
      },
      set(value) {
        Object.defineProperty(this, "toString", { value, configurable: true, writable: true });
      }
    });
  }
};
var $ZodError = $constructor("$ZodError", initializer);
var $ZodRealError = $constructor("$ZodError", initializer, undefined, {
  Parent: Error
});
function node(obj, key, make) {
  if (!Object.prototype.hasOwnProperty.call(obj, key)) {
    if (key === "__proto__") {
      Object.defineProperty(obj, key, { value: make(), writable: true, enumerable: true, configurable: true });
    } else {
      obj[key] = make();
    }
  }
  return obj[key];
}
function flattenError(error, mapper = (issue) => issue.message) {
  const fieldErrors = {};
  const formErrors = [];
  for (const sub of error.issues) {
    if (sub.path.length > 0) {
      node(fieldErrors, sub.path[0], () => []).push(mapper(sub));
    } else {
      formErrors.push(mapper(sub));
    }
  }
  return { formErrors, fieldErrors };
}
function formatError(error, mapper = (issue) => issue.message) {
  const fieldErrors = { _errors: [] };
  const processError = (error, path = []) => {
    for (const issue of error.issues) {
      if (issue.code === "invalid_union" && issue.errors.length) {
        issue.errors.map((issues) => processError({ issues }, [...path, ...issue.path]));
      } else if (issue.code === "invalid_key") {
        processError({ issues: issue.issues }, [...path, ...issue.path]);
      } else if (issue.code === "invalid_element") {
        processError({ issues: issue.issues }, [...path, ...issue.path]);
      } else {
        const fullpath = [...path, ...issue.path];
        if (fullpath.length === 0) {
          fieldErrors._errors.push(mapper(issue));
        } else {
          let curr = fieldErrors;
          let i = 0;
          while (i < fullpath.length) {
            const el = fullpath[i];
            const terminal = i === fullpath.length - 1;
            if (el === "_errors") {
              if (terminal)
                curr._errors.push(mapper(issue));
              i++;
              continue;
            }
            if (!Object.prototype.hasOwnProperty.call(curr, el)) {
              Object.defineProperty(curr, el, {
                value: { _errors: [] },
                enumerable: true,
                writable: true,
                configurable: true
              });
            }
            const node = curr[el];
            if (terminal) {
              node._errors.push(mapper(issue));
            }
            curr = node;
            i++;
          }
        }
      }
    }
  };
  processError(error);
  return fieldErrors;
}

// node_modules/zod/v4/core/parse.js
function finalizeParams(callee, params) {
  return { callee: params?.callee ?? callee, Err: params?.Err };
}
var _parse = (_Err) => {
  const fn = (schema, value, _ctx, _params) => {
    const ctx = _ctx ? { ..._ctx, async: false } : { async: false };
    const result = schema._zod.run({ value, issues: [] }, ctx);
    if (result instanceof Promise) {
      throw new $ZodAsyncError;
    }
    if (result.issues.length) {
      const e = new (_params?.Err ?? _Err)(result.issues.map((iss) => finalizeIssue(iss, ctx, config())));
      captureStackTrace(e, _params?.callee ?? fn);
      throw e;
    }
    return result.value;
  };
  return fn;
};
var _parseAsync = (_Err) => {
  const fn = async (schema, value, _ctx, params) => {
    const ctx = _ctx ? { ..._ctx, async: true } : { async: true };
    let result = schema._zod.run({ value, issues: [] }, ctx);
    if (result instanceof Promise)
      result = await result;
    if (result.issues.length) {
      const e = new (params?.Err ?? _Err)(result.issues.map((iss) => finalizeIssue(iss, ctx, config())));
      captureStackTrace(e, params?.callee ?? fn);
      throw e;
    }
    return result.value;
  };
  return fn;
};
var _safeParse = (_Err) => (schema, value, _ctx) => {
  const ctx = _ctx ? { ..._ctx, async: false } : { async: false };
  const result = schema._zod.run({ value, issues: [] }, ctx);
  if (result instanceof Promise) {
    throw new $ZodAsyncError;
  }
  return result.issues.length ? failure(_Err, result.issues, ctx) : { success: true, data: result.value };
};
function failure(Err, issues, ctx) {
  let error;
  return {
    success: false,
    get error() {
      if (!error) {
        error = new Err(issues.map((iss) => finalizeIssue(iss, ctx, config())));
        issues = undefined;
        ctx = undefined;
      }
      return error;
    },
    set error(e) {
      error = e;
      issues = undefined;
      ctx = undefined;
    }
  };
}
var _safeParseAsync = (_Err) => async (schema, value, _ctx) => {
  const ctx = _ctx ? { ..._ctx, async: true } : { async: true };
  let result = schema._zod.run({ value, issues: [] }, ctx);
  if (result instanceof Promise)
    result = await result;
  return result.issues.length ? failure(_Err, result.issues, ctx) : { success: true, data: result.value };
};
var COMPILE_INVALID = /* @__PURE__ */ Symbol.for("zod.compile.invalid");
var COMPILE_FALLBACK = /* @__PURE__ */ Symbol.for("zod.compile.fallback");
var validate = (schema, value, _ctx) => {
  const validator = schema._zod.bag.validator;
  if (validator !== undefined) {
    if (validator(value) !== COMPILE_INVALID)
      return true;
    if (validator.definite === true && _ctx === undefined)
      return false;
  }
  return validateFallback(schema, value, _ctx);
};
function validateFallback(schema, value, _ctx) {
  const ctx = _ctx ? { ..._ctx, async: false, abortEarly: true } : { async: false, abortEarly: true };
  const fallbackRun = schema._zod.bag.fallbackRun;
  let result;
  if (fallbackRun) {
    ctx[COMPILE_FALLBACK] = true;
    result = fallbackRun({ value, issues: [] }, ctx);
  } else {
    result = schema._zod.run({ value, issues: [] }, ctx);
  }
  if (result instanceof Promise) {
    throw new $ZodAsyncError;
  }
  return result.issues.length === 0;
}
var validateAsync = async (schema, value, _ctx) => {
  const ctx = _ctx ? { ..._ctx, async: true, abortEarly: true } : { async: true, abortEarly: true };
  let result = schema._zod.run({ value, issues: [] }, ctx);
  if (result instanceof Promise)
    result = await result;
  return result.issues.length === 0;
};
var _encode = (_Err) => {
  const parse = _parse(_Err);
  const fn = (schema, value, _ctx, _params) => {
    const ctx = _ctx ? { ..._ctx, direction: "backward" } : { direction: "backward" };
    return parse(schema, value, ctx, finalizeParams(fn, _params));
  };
  return fn;
};
var _decode = (_Err) => {
  const parse = _parse(_Err);
  const fn = (schema, value, _ctx, _params) => {
    return parse(schema, value, _ctx, finalizeParams(fn, _params));
  };
  return fn;
};
var _encodeAsync = (_Err) => {
  const parseAsync = _parseAsync(_Err);
  const fn = async (schema, value, _ctx, _params) => {
    const ctx = _ctx ? { ..._ctx, direction: "backward" } : { direction: "backward" };
    return await parseAsync(schema, value, ctx, finalizeParams(fn, _params));
  };
  return fn;
};
var _decodeAsync = (_Err) => {
  const parseAsync = _parseAsync(_Err);
  const fn = async (schema, value, _ctx, _params) => {
    return await parseAsync(schema, value, _ctx, finalizeParams(fn, _params));
  };
  return fn;
};
var _safeEncode = (_Err) => (schema, value, _ctx) => {
  const ctx = _ctx ? { ..._ctx, direction: "backward" } : { direction: "backward" };
  return _safeParse(_Err)(schema, value, ctx);
};
var _safeDecode = (_Err) => (schema, value, _ctx) => {
  return _safeParse(_Err)(schema, value, _ctx);
};
var _safeEncodeAsync = (_Err) => async (schema, value, _ctx) => {
  const ctx = _ctx ? { ..._ctx, direction: "backward" } : { direction: "backward" };
  return _safeParseAsync(_Err)(schema, value, ctx);
};
var _safeDecodeAsync = (_Err) => async (schema, value, _ctx) => {
  return _safeParseAsync(_Err)(schema, value, _ctx);
};
// node_modules/zod/v4/core/regexes.js
var cuid = /^[cC][0-9a-z]{6,}$/;
var cuid2 = /^[0-9a-z]+$/;
var ulid = /^[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}$/;
var xid = /^[0-9a-vA-V]{20}$/;
var ksuid = /^[A-Za-z0-9]{27}$/;
var nanoid = /^[a-zA-Z0-9_-]{21}$/;
function nanoidOfLength(length) {
  return new RegExp(`^[a-zA-Z0-9_-]{${length}}$`);
}
var duration = /^P(?:(\d+W)|(?!.*W)(?=\d|T\d)(\d+Y)?(\d+M)?(\d+D)?(T(?=\d)(\d+H)?(\d+M)?(\d+([.,]\d+)?S)?)?)$/;
var guid = /^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$/;
var uuid = (version) => {
  if (!version)
    return /^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$/;
  return new RegExp(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-${version}[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12})$`);
};
var email = /^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$/;
var _emoji = `^(?=[\\s\\S]*[\\p{Extended_Pictographic}\\p{Regional_Indicator}\\u20E3])[\\p{Extended_Pictographic}\\p{Emoji_Component}]+$`;
function emoji() {
  return new RegExp(_emoji, "u");
}
var ipv4 = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])$/;
var ipv6 = /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:))$/;
var cidrv4 = /^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\/([0-9]|[1-2][0-9]|3[0-2])$/;
var cidrv6 = /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:))\/(12[0-8]|1[01][0-9]|[1-9]?[0-9])$/;
var base64 = /^$|^(?:[0-9a-zA-Z+/]{4})*(?:(?:[0-9a-zA-Z+/]{2}==)|(?:[0-9a-zA-Z+/]{3}=))?$/;
var base64url = /^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2,3})?$/;
var httpProtocol = /^https?$/;
var e164 = /^\+[1-9]\d{6,14}$/;
var dateSource = `(?:(?:\\d\\d[2468][048]|\\d\\d[13579][26]|\\d\\d0[48]|[02468][048]00|[13579][26]00)-02-29|\\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\\d|30)|(?:02)-(?:0[1-9]|1\\d|2[0-8])))`;
function anchor(source) {
  return new RegExp(`^${source}$`);
}
var date = /* @__PURE__ */ anchor(dateSource);
function timeSource(args) {
  const hhmm = `(?:[01]\\d|2[0-3]):[0-5]\\d`;
  const regex = typeof args.precision === "number" ? args.precision === -1 ? `${hhmm}` : args.precision === 0 ? `${hhmm}:[0-5]\\d` : `${hhmm}:[0-5]\\d\\.\\d{${args.precision}}` : args.seconds ? `${hhmm}:[0-5]\\d(?:\\.\\d+)?` : `${hhmm}(?::[0-5]\\d(?:\\.\\d+)?)?`;
  return regex;
}
function time(args) {
  return new RegExp(`^${timeSource(args)}$`);
}
function datetime(args) {
  const opts = ["Z"];
  if (args.offset)
    opts.push(`([+-](?:[01]\\d|2[0-3]):[0-5]\\d)`);
  const qualified = `${timeSource({ precision: args.precision, seconds: true })}(?:${opts.join("|")})`;
  const timeRegex = args.local ? `${qualified}|${timeSource({ precision: args.precision })}` : qualified;
  return new RegExp(`^${dateSource}T(?:${timeRegex})$`);
}
var anyString = /^[\s\S]{0,}$/;
var number = /^-?\d+(?:\.\d+)?$/;
var boolean = /^(?:true|false)$/i;
var lowercase = /^[^A-Z]*$/;
var uppercase = /^[^a-z]*$/;

// node_modules/zod/v4/core/checks.js
var $ZodCheck = /* @__PURE__ */ $constructor("$ZodCheck", (inst, def) => {
  var _a;
  inst._zod ?? (inst._zod = {});
  inst._zod.def = def;
  (_a = inst._zod).onattach ?? (_a.onattach = []);
});
var _whenHasLength = (payload) => {
  const val = payload.value;
  return !nullish(val) && val.length !== undefined;
};
var numericOriginMap = {
  number: "number",
  bigint: "bigint",
  object: "date"
};
var $ZodCheckLessThan = /* @__PURE__ */ $constructor("$ZodCheckLessThan", (inst, def) => {
  $ZodCheck.init(inst, def);
  const origin = numericOriginMap[typeof def.value];
  inst._zod.check = (payload) => {
    if (def.inclusive ? payload.value <= def.value : payload.value < def.value) {
      return;
    }
    payload.issues.push({
      origin: numericOriginMap[typeof payload.value] ?? origin,
      code: "too_big",
      maximum: typeof def.value === "object" ? def.value.getTime() : def.value,
      input: payload.value,
      inclusive: def.inclusive,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckGreaterThan = /* @__PURE__ */ $constructor("$ZodCheckGreaterThan", (inst, def) => {
  $ZodCheck.init(inst, def);
  const origin = numericOriginMap[typeof def.value];
  inst._zod.check = (payload) => {
    if (def.inclusive ? payload.value >= def.value : payload.value > def.value) {
      return;
    }
    payload.issues.push({
      origin: numericOriginMap[typeof payload.value] ?? origin,
      code: "too_small",
      minimum: typeof def.value === "object" ? def.value.getTime() : def.value,
      input: payload.value,
      inclusive: def.inclusive,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckMultipleOf = /* @__PURE__ */ $constructor("$ZodCheckMultipleOf", (inst, def) => {
  $ZodCheck.init(inst, def);
  inst._zod.check = (payload) => {
    if (typeof payload.value !== typeof def.value)
      throw new Error("Cannot mix number and bigint in multiple_of check.");
    const isMultiple = typeof payload.value === "bigint" ? def.value !== BigInt(0) && payload.value % def.value === BigInt(0) : floatSafeRemainder(payload.value, def.value) === 0;
    if (isMultiple)
      return;
    payload.issues.push({
      origin: typeof payload.value,
      code: "not_multiple_of",
      divisor: def.value,
      input: payload.value,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckNumberFormat = /* @__PURE__ */ $constructor("$ZodCheckNumberFormat", (inst, def) => {
  $ZodCheck.init(inst, def);
  def.format = def.format || "float64";
  const isInt = def.format?.includes("int");
  const origin = isInt ? "int" : "number";
  const [minimum, maximum] = NUMBER_FORMAT_RANGES[def.format];
  inst._zod.check = (payload) => {
    const input = payload.value;
    if (isInt) {
      if (!Number.isInteger(input)) {
        payload.issues.push({
          expected: origin,
          format: def.format,
          code: "invalid_type",
          continue: false,
          input,
          inst
        });
        return;
      }
      if (!Number.isSafeInteger(input)) {
        if (input > 0) {
          payload.issues.push({
            input,
            code: "too_big",
            maximum: Number.MAX_SAFE_INTEGER,
            note: "Integers must be within the safe integer range.",
            inst,
            origin,
            inclusive: true,
            continue: !def.abort
          });
        } else {
          payload.issues.push({
            input,
            code: "too_small",
            minimum: Number.MIN_SAFE_INTEGER,
            note: "Integers must be within the safe integer range.",
            inst,
            origin,
            inclusive: true,
            continue: !def.abort
          });
        }
        return;
      }
    }
    if (input < minimum) {
      payload.issues.push({
        origin: "number",
        input,
        code: "too_small",
        minimum,
        inclusive: true,
        inst,
        continue: !def.abort
      });
    }
    if (input > maximum) {
      payload.issues.push({
        origin: "number",
        input,
        code: "too_big",
        maximum,
        inclusive: true,
        inst,
        continue: !def.abort
      });
    }
  };
});
var $ZodCheckMaxLength = /* @__PURE__ */ $constructor("$ZodCheckMaxLength", (inst, def) => {
  var _a;
  $ZodCheck.init(inst, def);
  (_a = inst._zod.def).when ?? (_a.when = _whenHasLength);
  inst._zod.check = (payload) => {
    const input = payload.value;
    const units = input.length;
    const length = typeof input === "string" && units > def.maximum ? codePointLength(input) : units;
    if (length <= def.maximum)
      return;
    const origin = getLengthableOrigin(input);
    payload.issues.push({
      origin,
      code: "too_big",
      maximum: def.maximum,
      inclusive: true,
      input,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckMinLength = /* @__PURE__ */ $constructor("$ZodCheckMinLength", (inst, def) => {
  var _a;
  $ZodCheck.init(inst, def);
  (_a = inst._zod.def).when ?? (_a.when = _whenHasLength);
  inst._zod.check = (payload) => {
    const input = payload.value;
    const units = input.length;
    const length = typeof input === "string" && units >= def.minimum && units < def.minimum * 2 ? codePointLength(input) : units;
    if (length >= def.minimum)
      return;
    const origin = getLengthableOrigin(input);
    payload.issues.push({
      origin,
      code: "too_small",
      minimum: def.minimum,
      inclusive: true,
      input,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckLengthEquals = /* @__PURE__ */ $constructor("$ZodCheckLengthEquals", (inst, def) => {
  var _a;
  $ZodCheck.init(inst, def);
  (_a = inst._zod.def).when ?? (_a.when = _whenHasLength);
  inst._zod.check = (payload) => {
    const input = payload.value;
    const units = input.length;
    const length = typeof input === "string" && units >= def.length && units <= def.length * 2 ? codePointLength(input) : units;
    if (length === def.length)
      return;
    const origin = getLengthableOrigin(input);
    const tooBig = length > def.length;
    payload.issues.push({
      origin,
      ...tooBig ? { code: "too_big", maximum: def.length } : { code: "too_small", minimum: def.length },
      inclusive: true,
      exact: true,
      input: payload.value,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckStringFormat = /* @__PURE__ */ $constructor("$ZodCheckStringFormat", (inst, def) => {
  var _a, _b;
  $ZodCheck.init(inst, def);
  if (def.pattern)
    (_a = inst._zod).check ?? (_a.check = (payload) => {
      def.pattern.lastIndex = 0;
      if (def.pattern.test(payload.value))
        return;
      payload.issues.push({
        origin: "string",
        code: "invalid_format",
        format: def.format,
        input: payload.value,
        ...def.pattern ? { pattern: def.pattern.toString() } : {},
        inst,
        continue: !def.abort
      });
    });
  else
    (_b = inst._zod).check ?? (_b.check = () => {});
});
var $ZodCheckRegex = /* @__PURE__ */ $constructor("$ZodCheckRegex", (inst, def) => {
  $ZodCheckStringFormat.init(inst, def);
  inst._zod.check = (payload) => {
    def.pattern.lastIndex = 0;
    if (def.pattern.test(payload.value))
      return;
    payload.issues.push({
      origin: "string",
      code: "invalid_format",
      format: "regex",
      input: payload.value,
      pattern: def.pattern.toString(),
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckLowerCase = /* @__PURE__ */ $constructor("$ZodCheckLowerCase", (inst, def) => {
  def.pattern ?? (def.pattern = lowercase);
  $ZodCheckStringFormat.init(inst, def);
});
var $ZodCheckUpperCase = /* @__PURE__ */ $constructor("$ZodCheckUpperCase", (inst, def) => {
  def.pattern ?? (def.pattern = uppercase);
  $ZodCheckStringFormat.init(inst, def);
});
var $ZodCheckIncludes = /* @__PURE__ */ $constructor("$ZodCheckIncludes", (inst, def) => {
  $ZodCheck.init(inst, def);
  const escapedRegex = escapeRegex(def.includes);
  const pattern = new RegExp(typeof def.position === "number" ? `^.{${def.position},}${escapedRegex}` : escapedRegex);
  def.pattern = pattern;
  inst._zod.check = (payload) => {
    if (payload.value.includes(def.includes, def.position))
      return;
    payload.issues.push({
      origin: "string",
      code: "invalid_format",
      format: "includes",
      includes: def.includes,
      input: payload.value,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckStartsWith = /* @__PURE__ */ $constructor("$ZodCheckStartsWith", (inst, def) => {
  $ZodCheck.init(inst, def);
  const pattern = new RegExp(`^${escapeRegex(def.prefix)}.*`);
  def.pattern ?? (def.pattern = pattern);
  inst._zod.check = (payload) => {
    if (payload.value.startsWith(def.prefix))
      return;
    payload.issues.push({
      origin: "string",
      code: "invalid_format",
      format: "starts_with",
      prefix: def.prefix,
      input: payload.value,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckEndsWith = /* @__PURE__ */ $constructor("$ZodCheckEndsWith", (inst, def) => {
  $ZodCheck.init(inst, def);
  const pattern = new RegExp(`.*${escapeRegex(def.suffix)}$`);
  def.pattern ?? (def.pattern = pattern);
  inst._zod.check = (payload) => {
    if (payload.value.endsWith(def.suffix))
      return;
    payload.issues.push({
      origin: "string",
      code: "invalid_format",
      format: "ends_with",
      suffix: def.suffix,
      input: payload.value,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodCheckOverwrite = /* @__PURE__ */ $constructor("$ZodCheckOverwrite", (inst, def) => {
  $ZodCheck.init(inst, def);
  inst._zod.check = (payload) => {
    payload.value = def.tx(payload.value);
  };
});

// node_modules/zod/v4/core/doc.js
class Doc {
  constructor(args = [], closed = {}) {
    this.content = [];
    this.indent = 0;
    this.args = args;
    this.closed = closed;
  }
  indented(fn) {
    this.indent += 1;
    try {
      fn(this);
    } finally {
      this.indent -= 1;
    }
  }
  write(arg) {
    if (typeof arg === "function") {
      arg(this, { execution: "sync" });
      arg(this, { execution: "async" });
      return;
    }
    const content = arg;
    const lines = content.split(`
`).filter((x) => x);
    const minIndent = Math.min(...lines.map((x) => x.length - x.trimStart().length));
    const dedented = lines.map((x) => x.slice(minIndent)).map((x) => " ".repeat(this.indent * 2) + x);
    for (const line of dedented) {
      this.content.push(line);
    }
  }
  compile() {
    const F = Function;
    const content = this?.content ?? [``];
    const factory = new F(...Object.keys(this.closed), `return function (${this.args.join(", ")}) {
${content.join(`
`)}
};`);
    return factory(...Object.values(this.closed));
  }
}

// node_modules/zod/v4/core/versions.js
var version = {
  major: 4,
  minor: 6,
  patch: 7
};

// node_modules/zod/v4/core/schemas.js
var $ZodType = /* @__PURE__ */ $constructor("$ZodType", (inst, def) => {
  var _a;
  inst ?? (inst = {});
  inst._zod.def = def;
  inst._zod.bag = inst._zod.bag || {};
  inst._zod.version = version;
  const defChecks = inst._zod.def.checks;
  const checks = inst._zod.traits.has("$ZodCheck") ? [inst, ...defChecks ?? []] : defChecks?.length ? [...defChecks] : [];
  for (const ch of checks) {
    for (const fn of ch._zod.onattach) {
      fn(inst);
    }
  }
  if (checks.length === 0) {
    (_a = inst._zod).deferred ?? (_a.deferred = []);
    inst._zod.deferred?.push(() => {
      inst._zod.run = inst._zod.parse;
    });
  } else {
    const runChecks = (payload, checks, ctx) => {
      if (payload.memo)
        return payload;
      let isAborted = aborted(payload);
      let asyncResult;
      for (const ch of checks) {
        if (ch._zod.def.when) {
          if (explicitlyAborted(payload))
            continue;
          const shouldRun = ch._zod.def.when(payload);
          if (!shouldRun)
            continue;
        } else if (isAborted) {
          continue;
        }
        const currLen = payload.issues.length;
        const _ = ch._zod.check(payload);
        if (_ instanceof Promise && ctx?.async === false) {
          throw new $ZodAsyncError;
        }
        if (asyncResult || _ instanceof Promise) {
          asyncResult = (asyncResult ?? Promise.resolve()).then(async () => {
            await _;
            const nextLen = payload.issues.length;
            if (nextLen === currLen)
              return;
            attachSchema(payload.issues, currLen, inst);
            if (!isAborted)
              isAborted = aborted(payload, currLen);
          });
        } else {
          const nextLen = payload.issues.length;
          if (nextLen === currLen)
            continue;
          attachSchema(payload.issues, currLen, inst);
          if (!isAborted)
            isAborted = aborted(payload, currLen);
        }
      }
      if (asyncResult) {
        return asyncResult.then(() => {
          return payload;
        });
      }
      return payload;
    };
    const handleCanaryResult = (canary, payload, ctx) => {
      if (aborted(canary)) {
        canary.aborted = true;
        return canary;
      }
      const checkResult = runChecks(payload, checks, ctx);
      if (checkResult instanceof Promise) {
        if (ctx.async === false)
          throw new $ZodAsyncError;
        return checkResult.then((checkResult) => inst._zod.parse(checkResult, ctx));
      }
      return inst._zod.parse(checkResult, ctx);
    };
    inst._zod.run = (payload, ctx) => {
      if (ctx.skipChecks) {
        return inst._zod.parse(payload, ctx);
      }
      if (ctx.direction === "backward") {
        const canary = inst._zod.parse({ value: payload.value, issues: [] }, { ...ctx, skipChecks: true });
        if (canary instanceof Promise) {
          return canary.then((canary) => {
            return handleCanaryResult(canary, payload, ctx);
          });
        }
        return handleCanaryResult(canary, payload, ctx);
      }
      const result = inst._zod.parse(payload, ctx);
      if (result instanceof Promise) {
        if (ctx.async === false)
          throw new $ZodAsyncError;
        return result.then((result) => runChecks(result, checks, ctx));
      }
      return runChecks(result, checks, ctx);
    };
  }
}, {
  get "~standard"() {
    return hide(this, "~standard", standardProps(this));
  },
  set "~standard"(value) {
    own(this, "~standard", value);
  }
});
var toStandardResult = (r, ctx) => r.issues.length ? { issues: r.issues.map((iss) => finalizeIssue(iss, ctx, config())) } : { value: r.value };
async function validateAsync2(inst, value) {
  const ctx = { async: true };
  return toStandardResult(await inst._zod.run({ value, issues: [] }, ctx), ctx);
}
function standardProps(inst) {
  return {
    validate: (value) => {
      const ctx = { async: false };
      try {
        const r = inst._zod.run({ value, issues: [] }, ctx);
        if (!(r instanceof Promise))
          return toStandardResult(r, ctx);
      } catch (_) {}
      return validateAsync2(inst, value);
    },
    vendor: "zod",
    version: 1
  };
}
var $ZodString = /* @__PURE__ */ $constructor("$ZodString", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.pattern = def.pattern ?? anyString;
  inst._zod.parse = (payload, _) => {
    if (def.coerce)
      try {
        payload.value = String(payload.value);
      } catch (_) {}
    if (typeof payload.value === "string")
      return payload;
    payload.issues.push({
      expected: "string",
      code: "invalid_type",
      input: payload.value,
      inst
    });
    return payload;
  };
});
var $ZodStringFormat = /* @__PURE__ */ $constructor("$ZodStringFormat", (inst, def) => {
  $ZodCheckStringFormat.init(inst, def);
  $ZodString.init(inst, def);
});
var $ZodGUID = /* @__PURE__ */ $constructor("$ZodGUID", (inst, def) => {
  def.pattern ?? (def.pattern = guid);
  $ZodStringFormat.init(inst, def);
});
var $ZodUUID = /* @__PURE__ */ $constructor("$ZodUUID", (inst, def) => {
  if (def.version) {
    const versionMap = {
      v1: 1,
      v2: 2,
      v3: 3,
      v4: 4,
      v5: 5,
      v6: 6,
      v7: 7,
      v8: 8
    };
    const v = versionMap[def.version];
    if (v === undefined)
      throw new Error(`Invalid UUID version: "${def.version}"`);
    def.pattern ?? (def.pattern = uuid(v));
  } else
    def.pattern ?? (def.pattern = uuid());
  $ZodStringFormat.init(inst, def);
});
var $ZodEmail = /* @__PURE__ */ $constructor("$ZodEmail", (inst, def) => {
  def.pattern ?? (def.pattern = email);
  $ZodStringFormat.init(inst, def);
});
var URL_BAD_FORMAT = 1;
var URL_UNPARSEABLE = 2;
function canParseURL(input) {
  try {
    if (typeof URL !== "undefined" && typeof URL.canParse === "function")
      return URL.canParse(input);
    new URL(input);
    return true;
  } catch {
    return false;
  }
}
function validateURL(trimmed, def) {
  if (!("normalize" in def) && !("hostname" in def) && !("protocol" in def)) {
    return canParseURL(trimmed) || URL_UNPARSEABLE;
  }
  return parseURLObject(trimmed, def);
}
function parseURLObject(trimmed, def) {
  if (!def.normalize && def.protocol?.source === httpProtocol.source && !/^https?:\/\//i.test(trimmed)) {
    return URL_BAD_FORMAT;
  }
  try {
    if (typeof URL !== "undefined") {
      const URLStatic = URL;
      if (typeof URLStatic.parse === "function")
        return URLStatic.parse(trimmed) ?? URL_UNPARSEABLE;
    }
    return new URL(trimmed);
  } catch {
    return URL_UNPARSEABLE;
  }
}
var asciiTabOrNewline = /[\t\n\r]/g;
function stripTabAndNewline(value) {
  return value.replace(asciiTabOrNewline, "");
}
function urlHostnameOk(url, hostname) {
  hostname.lastIndex = 0;
  return hostname.test(url.hostname);
}
function urlProtocolOk(url, protocol) {
  protocol.lastIndex = 0;
  return protocol.test(url.protocol.endsWith(":") ? url.protocol.slice(0, -1) : url.protocol);
}
var $ZodURL = /* @__PURE__ */ $constructor("$ZodURL", (inst, def) => {
  $ZodStringFormat.init(inst, def);
  inst._zod.check = (payload) => {
    try {
      const trimmed = payload.value.trim();
      const url = validateURL(trimmed, def);
      if (url === URL_BAD_FORMAT) {
        payload.issues.push({
          code: "invalid_format",
          format: "url",
          note: "Invalid URL format",
          input: payload.value,
          inst,
          continue: !def.abort
        });
        return;
      }
      if (url === URL_UNPARSEABLE) {
        payload.issues.push({
          code: "invalid_format",
          format: "url",
          input: payload.value,
          inst,
          continue: !def.abort
        });
        return;
      }
      if (url === true) {
        payload.value = stripTabAndNewline(trimmed);
        return;
      }
      if (def.hostname && !urlHostnameOk(url, def.hostname)) {
        payload.issues.push({
          code: "invalid_format",
          format: "url",
          note: "Invalid hostname",
          pattern: def.hostname.source,
          input: payload.value,
          inst,
          continue: !def.abort
        });
      }
      if (def.protocol && !urlProtocolOk(url, def.protocol)) {
        payload.issues.push({
          code: "invalid_format",
          format: "url",
          note: "Invalid protocol",
          pattern: def.protocol.source,
          input: payload.value,
          inst,
          continue: !def.abort
        });
      }
      payload.value = def.normalize ? url.href : stripTabAndNewline(trimmed);
      return;
    } catch (_) {
      payload.issues.push({
        code: "invalid_format",
        format: "url",
        input: payload.value,
        inst,
        continue: !def.abort
      });
    }
  };
});
var $ZodEmoji = /* @__PURE__ */ $constructor("$ZodEmoji", (inst, def) => {
  def.pattern ?? (def.pattern = emoji());
  $ZodStringFormat.init(inst, def);
});
var $ZodNanoID = /* @__PURE__ */ $constructor("$ZodNanoID", (inst, def) => {
  if (def.length !== undefined && (!Number.isInteger(def.length) || def.length < 1))
    throw new Error(`Invalid nanoid length: ${def.length}`);
  def.pattern ?? (def.pattern = def.length === undefined ? nanoid : nanoidOfLength(def.length));
  $ZodStringFormat.init(inst, def);
});
var $ZodCUID = /* @__PURE__ */ $constructor("$ZodCUID", (inst, def) => {
  def.pattern ?? (def.pattern = cuid);
  $ZodStringFormat.init(inst, def);
});
var $ZodCUID2 = /* @__PURE__ */ $constructor("$ZodCUID2", (inst, def) => {
  def.pattern ?? (def.pattern = cuid2);
  $ZodStringFormat.init(inst, def);
});
var $ZodULID = /* @__PURE__ */ $constructor("$ZodULID", (inst, def) => {
  def.pattern ?? (def.pattern = ulid);
  $ZodStringFormat.init(inst, def);
});
var $ZodXID = /* @__PURE__ */ $constructor("$ZodXID", (inst, def) => {
  def.pattern ?? (def.pattern = xid);
  $ZodStringFormat.init(inst, def);
});
var $ZodKSUID = /* @__PURE__ */ $constructor("$ZodKSUID", (inst, def) => {
  def.pattern ?? (def.pattern = ksuid);
  $ZodStringFormat.init(inst, def);
});
var $ZodISODateTime = /* @__PURE__ */ $constructor("$ZodISODateTime", (inst, def) => {
  def.pattern ?? (def.pattern = datetime(def));
  $ZodStringFormat.init(inst, def);
});
var $ZodISODate = /* @__PURE__ */ $constructor("$ZodISODate", (inst, def) => {
  def.pattern ?? (def.pattern = date);
  $ZodStringFormat.init(inst, def);
});
var $ZodISOTime = /* @__PURE__ */ $constructor("$ZodISOTime", (inst, def) => {
  def.pattern ?? (def.pattern = time(def));
  $ZodStringFormat.init(inst, def);
});
var $ZodISODuration = /* @__PURE__ */ $constructor("$ZodISODuration", (inst, def) => {
  def.pattern ?? (def.pattern = duration);
  $ZodStringFormat.init(inst, def);
});
var $ZodIPv4 = /* @__PURE__ */ $constructor("$ZodIPv4", (inst, def) => {
  def.pattern ?? (def.pattern = ipv4);
  $ZodStringFormat.init(inst, def);
});
var ipv6Alphabet = /^[0-9a-fA-F:.]+$/;
function isValidIPv6(value) {
  if (!ipv6Alphabet.test(value))
    return false;
  return canParseURL(`http://[${value}]`);
}
var $ZodIPv6 = /* @__PURE__ */ $constructor("$ZodIPv6", (inst, def) => {
  def.pattern ?? (def.pattern = ipv6);
  $ZodStringFormat.init(inst, def);
  inst._zod.check = (payload) => {
    if (!isValidIPv6(payload.value)) {
      payload.issues.push({
        code: "invalid_format",
        format: "ipv6",
        input: payload.value,
        inst,
        continue: !def.abort
      });
    }
  };
});
var $ZodCIDRv4 = /* @__PURE__ */ $constructor("$ZodCIDRv4", (inst, def) => {
  def.pattern ?? (def.pattern = cidrv4);
  $ZodStringFormat.init(inst, def);
});
function isValidCIDRv6(value) {
  const parts = value.split("/");
  if (parts.length !== 2)
    return false;
  const [address, prefix] = parts;
  if (!prefix)
    return false;
  const prefixNum = Number(prefix);
  if (`${prefixNum}` !== prefix)
    return false;
  if (prefixNum < 0 || prefixNum > 128)
    return false;
  return isValidIPv6(address);
}
var $ZodCIDRv6 = /* @__PURE__ */ $constructor("$ZodCIDRv6", (inst, def) => {
  def.pattern ?? (def.pattern = cidrv6);
  $ZodStringFormat.init(inst, def);
  inst._zod.check = (payload) => {
    if (!isValidCIDRv6(payload.value)) {
      payload.issues.push({
        code: "invalid_format",
        format: "cidrv6",
        input: payload.value,
        inst,
        continue: !def.abort
      });
    }
  };
});
function isValidBase64(data) {
  if (data === "")
    return true;
  if (/\s/.test(data))
    return false;
  if (data.length % 4 !== 0)
    return false;
  try {
    atob(data);
    return true;
  } catch {
    return false;
  }
}
var base64Charset = /^[0-9a-zA-Z+/]*={0,2}$/;
var $ZodBase64 = /* @__PURE__ */ $constructor("$ZodBase64", (inst, def) => {
  def.pattern ?? (def.pattern = base64Charset);
  $ZodStringFormat.init(inst, def);
  inst._zod.check = (payload) => {
    if (isValidBase64(payload.value))
      return;
    payload.issues.push({
      code: "invalid_format",
      format: "base64",
      input: payload.value,
      inst,
      continue: !def.abort
    });
  };
});
var base64urlCharset = /^[A-Za-z0-9_-]*$/;
function isValidBase64URL(data) {
  if (!base64urlCharset.test(data))
    return false;
  const base64 = data.replace(/[-_]/g, (c) => c === "-" ? "+" : "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  return isValidBase64(padded);
}
var $ZodBase64URL = /* @__PURE__ */ $constructor("$ZodBase64URL", (inst, def) => {
  def.pattern ?? (def.pattern = base64urlCharset);
  $ZodStringFormat.init(inst, def);
  inst._zod.check = (payload) => {
    if (isValidBase64URL(payload.value))
      return;
    payload.issues.push({
      code: "invalid_format",
      format: "base64url",
      input: payload.value,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodE164 = /* @__PURE__ */ $constructor("$ZodE164", (inst, def) => {
  def.pattern ?? (def.pattern = e164);
  $ZodStringFormat.init(inst, def);
});
function isValidJWT(token, algorithm = null) {
  try {
    const tokensParts = token.split(".");
    if (tokensParts.length !== 3)
      return false;
    const [header] = tokensParts;
    if (!header)
      return false;
    const parsedHeader = JSON.parse(atob(header));
    if ("typ" in parsedHeader && parsedHeader?.typ !== "JWT")
      return false;
    if (!parsedHeader.alg)
      return false;
    if (algorithm && (!("alg" in parsedHeader) || parsedHeader.alg !== algorithm))
      return false;
    return true;
  } catch {
    return false;
  }
}
var $ZodJWT = /* @__PURE__ */ $constructor("$ZodJWT", (inst, def) => {
  $ZodStringFormat.init(inst, def);
  inst._zod.check = (payload) => {
    if (isValidJWT(payload.value, def.alg))
      return;
    payload.issues.push({
      code: "invalid_format",
      format: "jwt",
      input: payload.value,
      inst,
      continue: !def.abort
    });
  };
});
var $ZodNumber = /* @__PURE__ */ $constructor("$ZodNumber", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.pattern = number;
  inst._zod.parse = (payload, _ctx) => {
    if (def.coerce)
      try {
        payload.value = Number(payload.value);
      } catch (_) {}
    const input = payload.value;
    if (typeof input === "number" && !Number.isNaN(input) && Number.isFinite(input)) {
      return payload;
    }
    const received = typeof input === "number" ? Number.isNaN(input) ? "NaN" : !Number.isFinite(input) ? String(input) : undefined : undefined;
    payload.issues.push({
      expected: "number",
      code: "invalid_type",
      input,
      inst,
      ...received ? { received } : {}
    });
    return payload;
  };
});
var $ZodNumberFormat = /* @__PURE__ */ $constructor("$ZodNumberFormat", (inst, def) => {
  $ZodCheckNumberFormat.init(inst, def);
  $ZodNumber.init(inst, def);
});
var $ZodBoolean = /* @__PURE__ */ $constructor("$ZodBoolean", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.pattern = boolean;
  inst._zod.parse = (payload, _ctx) => {
    if (def.coerce)
      try {
        payload.value = Boolean(payload.value);
      } catch (_) {}
    const input = payload.value;
    if (typeof input === "boolean")
      return payload;
    payload.issues.push({
      expected: "boolean",
      code: "invalid_type",
      input,
      inst
    });
    return payload;
  };
});
var $ZodUnknown = /* @__PURE__ */ $constructor("$ZodUnknown", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.parse = (payload) => payload;
});
var $ZodNever = /* @__PURE__ */ $constructor("$ZodNever", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.parse = (payload, _ctx) => {
    payload.issues.push({
      expected: "never",
      code: "invalid_type",
      input: payload.value,
      inst
    });
    return payload;
  };
});
function capSize(inst, size) {
  const caps = sizeCaps(inst._zod.def.checks);
  if (!caps.length)
    return;
  const cap = Math.min(...caps.map((c) => c[0]));
  const parse = inst._zod.parse;
  inst._zod.parse = (payload, ctx) => {
    const n = size(payload.value);
    if (n > cap && !ctx?.skipChecks && ctx?.direction !== "backward") {
      for (const [max, ch] of sizeCaps(inst._zod.def.checks)) {
        if (n > max && ch._zod.def.when(payload)) {
          const start = payload.issues.length;
          ch._zod.check(payload);
          payload.issues[start].continue = false;
          attachSchema(payload.issues, start, inst);
          return payload;
        }
      }
    }
    return parse(payload, ctx);
  };
}
var arraySize = (input) => Array.isArray(input) ? input.length : -1;
function handleArrayResult(result, final, index) {
  if (result.issues.length) {
    final.issues.push(...prefixIssues(index, result.issues));
  }
  final.value[index] = result.value;
}
var $ZodArray = /* @__PURE__ */ $constructor("$ZodArray", (inst, def) => {
  $ZodType.init(inst, def);
  const memo = globalConfig.memoizer;
  memo?.attach(inst);
  inst._zod.parse = (payload, ctx) => {
    const input = payload.value;
    if (!Array.isArray(input)) {
      payload.issues.push({
        expected: "array",
        code: "invalid_type",
        input,
        inst
      });
      return payload;
    }
    payload.value = memo ? memo.alloc(inst, payload, Array(input.length), ctx) : Array(input.length);
    const proms = [];
    const abortEarly = ctx?.abortEarly;
    for (let i = 0;i < input.length; i++) {
      const item = input[i];
      const result = def.element._zod.run({
        value: item,
        issues: []
      }, ctx);
      if (result instanceof Promise) {
        proms.push(result.then((result) => handleArrayResult(result, payload, i)));
      } else {
        handleArrayResult(result, payload, i);
        if (abortEarly && result.issues.length !== 0 && aborted(result))
          break;
      }
    }
    if (proms.length) {
      return Promise.all(proms).then(() => payload);
    }
    return payload;
  };
  capSize(inst, arraySize);
});
function handlePropertyResult(result, final, key, input, optin, optout) {
  const isPresent = key in input;
  const isOptionalOut = optout === "optional";
  if (!isPresent && isOptionalOut && optin === "optional") {
    return;
  }
  if (result.issues.length) {
    if (optin !== undefined && isOptionalOut && !isPresent) {
      return;
    }
    final.issues.push(...prefixIssues(key, result.issues));
  }
  if (!isPresent && optin === undefined) {
    if (!result.issues.length) {
      final.issues.push({
        code: "invalid_type",
        expected: "nonoptional",
        input: undefined,
        path: [key]
      });
    }
    return;
  }
  if (result.value === undefined) {
    if (isPresent || optin === "defaulted" && !isOptionalOut) {
      final.value[key] = undefined;
    }
  } else {
    final.value[key] = result.value;
  }
}
var NO_SYMBOL_KEYS = [];
function normalizeDef(def) {
  const keys = Object.keys(def.shape);
  const ownSymbols = Object.getOwnPropertySymbols(def.shape);
  const symbolKeys = ownSymbols.length ? ownSymbols : NO_SYMBOL_KEYS;
  const allKeys = symbolKeys.length ? [...keys, ...symbolKeys] : keys;
  for (const k of allKeys) {
    if (!def.shape?.[k]?._zod?.traits?.has("$ZodType")) {
      throw new Error(`Invalid element at key "${String(k)}": expected a Zod schema`);
    }
  }
  const okeys = optionalKeys(def.shape);
  return {
    ...def,
    allKeys,
    symbolKeys,
    keySet: new Set(keys),
    numKeys: keys.length,
    optionalKeys: new Set(okeys)
  };
}
function handleCatchall(proms, input, payload, ctx, def, inst, abortEarly) {
  const unrecognized = [];
  const keySet = def.keySet;
  const _catchall = def.catchall._zod;
  const t = _catchall.def.type;
  const optin = _catchall.optin;
  const optout = _catchall.optout;
  let seen = 0;
  for (const key in input) {
    if (abortEarly && payload.issues.length !== seen) {
      if (aborted(payload, seen))
        break;
      seen = payload.issues.length;
    }
    if (keySet.has(key))
      continue;
    if (key === "__proto__") {
      if (t === "never")
        unrecognized.push(key);
      continue;
    }
    if (t === "never") {
      unrecognized.push(key);
      continue;
    }
    const r = _catchall.run({ value: input[key], issues: [] }, ctx);
    if (r instanceof Promise) {
      proms.push(r.then((r) => handlePropertyResult(r, payload, key, input, optin, optout)));
    } else {
      handlePropertyResult(r, payload, key, input, optin, optout);
    }
  }
  if (unrecognized.length) {
    payload.issues.push({
      code: "unrecognized_keys",
      keys: unrecognized,
      input,
      inst,
      continue: true
    });
  }
  if (!proms.length)
    return payload;
  return Promise.all(proms).then(() => {
    return payload;
  });
}
var $ZodObject = /* @__PURE__ */ $constructor("$ZodObject", (inst, def) => {
  $ZodType.init(inst, def);
  const desc = Object.getOwnPropertyDescriptor(def, "shape");
  const sh = desc?.get ? desc.get.raw : def.shape ?? {};
  if (sh) {
    const get = () => {
      const newSh = { ...sh };
      Object.defineProperty(def, "shape", { value: newSh });
      get.raw = newSh;
      return newSh;
    };
    get.raw = sh;
    Object.defineProperty(def, "shape", { get });
  }
  const _normalized = cached(() => normalizeDef(def));
  defineLazyInternal(inst, "propValues", (zod) => {
    const shape = zod.def.shape;
    const propValues = {};
    for (const key in shape) {
      const field = shape[key]._zod;
      if (field.values) {
        if (!Object.prototype.hasOwnProperty.call(propValues, key)) {
          assignProp(propValues, key, new Set);
        }
        for (const v of field.values)
          propValues[key].add(v);
        if (field.optin !== undefined)
          propValues[key].add(undefined);
      }
    }
    return propValues;
  });
  const isObject2 = isObject;
  const catchall = def.catchall;
  let value;
  const memo = globalConfig.memoizer;
  memo?.attach(inst);
  inst._zod.parse = (payload, ctx) => {
    value ?? (value = _normalized.value);
    const input = payload.value;
    if (!isObject2(input)) {
      payload.issues.push({
        expected: "object",
        code: "invalid_type",
        input,
        inst
      });
      return payload;
    }
    payload.value = memo ? memo.alloc(inst, payload, {}, ctx) : {};
    const proms = [];
    const shape = value.shape;
    const abortEarly = ctx?.abortEarly;
    let seen = payload.issues.length;
    for (const key of value.allKeys) {
      if (abortEarly && payload.issues.length !== seen) {
        if (aborted(payload, seen))
          break;
        seen = payload.issues.length;
      }
      if (key === "__proto__")
        continue;
      const el = shape[key];
      const optin = el._zod.optin;
      const optout = el._zod.optout;
      const r = el._zod.run({ value: input[key], issues: [] }, ctx);
      if (r instanceof Promise) {
        proms.push(r.then((r) => handlePropertyResult(r, payload, key, input, optin, optout)));
      } else {
        handlePropertyResult(r, payload, key, input, optin, optout);
      }
    }
    if (!catchall) {
      return proms.length ? Promise.all(proms).then(() => payload) : payload;
    }
    return handleCatchall(proms, input, payload, ctx, _normalized.value, inst, abortEarly === true);
  };
});
var $ZodObjectJIT = /* @__PURE__ */ $constructor("$ZodObjectJIT", (inst, def) => {
  $ZodObject.init(inst, def);
  const superParse = inst._zod.parse;
  const _normalized = cached(() => normalizeDef(def));
  const memo = globalConfig.memoizer;
  const generateFastpass = (shape) => {
    const normalized = _normalized.value;
    const syms = normalized.symbolKeys;
    const doc = new Doc(["payload", "ctx"], { shape, inst, memo, syms });
    const parseStr = (k) => `shape[${k}]._zod.run({ value: input[${k}], issues: [] }, ctx)`;
    const prefixStr = (id, k) => `
          let ${id}_ab = false;
          for (let i = 0; i < ${id}.issues.length; i++) {
            const iss = ${id}.issues[i];
            iss.path = iss.path ? [${k}, ...iss.path] : [${k}];
            payload.issues.push(iss);
            if (iss.continue !== true) ${id}_ab = true;
          }
          if (${id}_ab && ctx && ctx.abortEarly) {
            payload.value = newResult;
            return payload;
          }`;
    doc.write(`const input = payload.value;`);
    const ids = Object.create(null);
    let counter = 0;
    for (const key of normalized.allKeys) {
      ids[key] = `key_${counter++}`;
    }
    doc.write(memo ? `const newResult = memo.alloc(inst, payload, {}, ctx);` : `const newResult = {};`);
    for (const key of normalized.allKeys) {
      if (key === "__proto__")
        continue;
      const id = ids[key];
      const k = typeof key === "symbol" ? `syms[${syms.indexOf(key)}]` : esc(key);
      const isPresent = `${k} in input`;
      const schema = shape[key];
      const optin = schema?._zod?.optin;
      const isOptionalIn = optin !== undefined;
      const isOptionalOut = schema?._zod?.optout === "optional";
      doc.write(`const ${id} = ${parseStr(k)};`);
      if (isOptionalIn && isOptionalOut) {
        const assign = optin === "optional" ? `${id}_present` : `${id}.value !== undefined || ${id}_present`;
        doc.write(`
        const ${id}_present = ${isPresent};
        if (!${id}.issues.length || ${id}_present) {
          if (${id}.issues.length) {${prefixStr(id, k)}
          }

          if (${assign}) {
            newResult[${k}] = ${id}.value;
          }
        }

      `);
      } else if (!isOptionalIn) {
        doc.write(`
        const ${id}_present = ${isPresent};
        if (${id}.issues.length) {${prefixStr(id, k)}
        }
        if (!${id}_present && !${id}.issues.length) {
          payload.issues.push({
            code: "invalid_type",
            expected: "nonoptional",
            input: undefined,
            path: [${k}]
          });
          if (ctx && ctx.abortEarly) {
            payload.value = newResult;
            return payload;
          }
        }

        if (${id}_present) {
          newResult[${k}] = ${id}.value;
        }

      `);
      } else {
        doc.write(`
        if (${id}.issues.length) {${prefixStr(id, k)}
        }
      `);
        if (optin === "defaulted") {
          doc.write(`newResult[${k}] = ${id}.value;`);
        } else {
          doc.write(`
        if (${id}.value !== undefined || ${isPresent}) {
          newResult[${k}] = ${id}.value;
        }
      `);
        }
      }
    }
    doc.write(`payload.value = newResult;`);
    doc.write(`return payload;`);
    return doc.compile();
  };
  let fastpass;
  const isObject2 = isObject;
  const jit = !globalConfig.jitless;
  const allowsEval2 = allowsEval;
  const fastEnabled = jit && allowsEval2.value;
  const catchall = def.catchall;
  let value;
  inst._zod.parse = (payload, ctx) => {
    value ?? (value = _normalized.value);
    const input = payload.value;
    if (!isObject2(input)) {
      payload.issues.push({
        expected: "object",
        code: "invalid_type",
        input,
        inst
      });
      return payload;
    }
    if (jit && fastEnabled && ctx?.async === false && ctx.jitless !== true) {
      if (!fastpass)
        fastpass = generateFastpass(def.shape);
      payload = fastpass(payload, ctx);
      if (!catchall)
        return payload;
      return handleCatchall([], input, payload, ctx, value, inst, ctx?.abortEarly === true);
    }
    return superParse(payload, ctx);
  };
});
function handleUnionResults(results, final, inst, ctx) {
  for (const result of results) {
    if (result.issues.length === 0) {
      final.value = result.value;
      return final;
    }
  }
  const nonaborted = results.filter((r) => !aborted(r));
  if (nonaborted.length === 1) {
    final.value = nonaborted[0].value;
    return nonaborted[0];
  }
  final.issues.push({
    code: "invalid_union",
    input: final.value,
    inst,
    errors: results.map((result) => result.issues.map((iss) => finalizeIssue(iss, ctx, config())))
  });
  return final;
}
var $ZodUnion = /* @__PURE__ */ $constructor("$ZodUnion", (inst, def) => {
  $ZodType.init(inst, def);
  defineLazyInternal(inst, "optin", (zod) => zod.def.options.some((o) => o._zod.optin === "defaulted") ? "defaulted" : zod.def.options.some((o) => o._zod.optin !== undefined) ? "optional" : undefined);
  defineLazyInternal(inst, "optout", (zod) => zod.def.options.some((o) => o._zod.optout === "optional") ? "optional" : undefined);
  defineLazyInternal(inst, "values", (zod) => {
    if (zod.def.options.every((o) => o._zod.values)) {
      return new Set(zod.def.options.flatMap((option) => Array.from(option._zod.values)));
    }
    return;
  });
  defineLazyInternal(inst, "pattern", (zod) => {
    if (zod.def.options.every((o) => o._zod.pattern)) {
      const patterns = zod.def.options.map((o) => o._zod.pattern);
      return new RegExp(`^(${patterns.map((p) => cleanRegex(p.source)).join("|")})$`);
    }
    return;
  });
  const first = def.options.length === 1 ? def.options[0]._zod.run : null;
  inst._zod.parse = (payload, ctx) => {
    if (first) {
      return first(payload, ctx);
    }
    let async = false;
    const results = [];
    for (const option of def.options) {
      const result = option._zod.run({
        value: payload.value,
        issues: []
      }, ctx);
      if (result instanceof Promise) {
        results.push(result);
        async = true;
      } else {
        if (result.issues.length === 0)
          return result;
        results.push(result);
      }
    }
    if (!async)
      return handleUnionResults(results, payload, inst, ctx);
    return Promise.all(results).then((results) => {
      return handleUnionResults(results, payload, inst, ctx);
    });
  };
});
function discriminatorMap(def) {
  const map = new Map;
  for (const option of def.options) {
    const values = option._zod.propValues?.[def.discriminator];
    if (!values || values.size === 0)
      throw new Error(`Invalid discriminated union option at index "${def.options.indexOf(option)}"`);
    for (const value of values) {
      if (map.has(value)) {
        if (value !== undefined)
          throw new Error(`Duplicate discriminator value "${String(value)}"`);
        map.set(value, null);
      } else {
        map.set(value, option);
      }
    }
  }
  return map;
}
var $ZodDiscriminatedUnion = /* @__PURE__ */ $constructor("$ZodDiscriminatedUnion", (inst, def) => {
  def.inclusive = false;
  $ZodUnion.init(inst, def);
  const _super = inst._zod.parse;
  defineLazyInternal(inst, "propValues", (zod) => {
    const propValues = {};
    let undefinedCount = 0;
    for (const option of zod.def.options) {
      const pv = option._zod.propValues;
      if (!pv || Object.keys(pv).length === 0)
        throw new Error(`Invalid discriminated union option at index "${zod.def.options.indexOf(option)}"`);
      if (pv[zod.def.discriminator]?.has(undefined))
        undefinedCount++;
      for (const [k, v] of Object.entries(pv)) {
        if (!Object.prototype.hasOwnProperty.call(propValues, k)) {
          assignProp(propValues, k, new Set);
        }
        for (const val of v) {
          propValues[k].add(val);
        }
      }
    }
    if (!zod.def.unionFallback && undefinedCount > 1)
      propValues[zod.def.discriminator]?.delete(undefined);
    return propValues;
  });
  def.options.forEach((option, i) => {
    const propShape = rawShape(option._zod.def);
    if (propShape && !Object.prototype.hasOwnProperty.call(propShape, def.discriminator)) {
      throw new Error(`Invalid discriminated union option at index "${i}"`);
    }
  });
  const disc = cached(() => discriminatorMap(def));
  inst._zod.parse = (payload, ctx) => {
    const input = payload.value;
    if (!isObject(input)) {
      payload.issues.push({
        code: "invalid_type",
        expected: "object",
        input,
        inst
      });
      return payload;
    }
    const value = input?.[def.discriminator];
    const opt = disc.value.get(value);
    if (opt && (value !== undefined || ctx.direction !== "backward")) {
      return opt._zod.run(payload, ctx);
    }
    if (def.unionFallback || ctx.direction === "backward") {
      return _super(payload, ctx);
    }
    payload.issues.push({
      code: "invalid_union",
      errors: [],
      note: "No matching discriminator",
      discriminator: def.discriminator,
      options: Array.from(disc.value.keys()).filter((value) => disc.value.get(value) !== null),
      input,
      path: [def.discriminator],
      inst
    });
    return payload;
  };
});
var $ZodIntersection = /* @__PURE__ */ $constructor("$ZodIntersection", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.parse = (payload, ctx) => {
    const input = payload.value;
    const left = def.left._zod.run({ value: input, issues: [] }, ctx);
    const right = def.right._zod.run({ value: input, issues: [] }, ctx);
    const async = left instanceof Promise || right instanceof Promise;
    if (async) {
      return Promise.all([left, right]).then(([left, right]) => {
        return handleIntersectionResults(payload, left, right);
      });
    }
    return handleIntersectionResults(payload, left, right);
  };
});
function mergeValues(a, b) {
  if (a === b) {
    return { valid: true, data: a };
  }
  if (a instanceof Date && b instanceof Date && +a === +b) {
    return { valid: true, data: a };
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const bKeys = Object.keys(b);
    const sharedKeys = Object.keys(a).filter((key) => bKeys.indexOf(key) !== -1);
    const newObj = { ...a, ...b };
    if (Object.prototype.hasOwnProperty.call(newObj, "__proto__"))
      delete newObj.__proto__;
    for (const key of sharedKeys) {
      if (key === "__proto__")
        continue;
      const sharedValue = mergeValues(a[key], b[key]);
      if (!sharedValue.valid) {
        return {
          valid: false,
          mergeErrorPath: [key, ...sharedValue.mergeErrorPath]
        };
      }
      newObj[key] = sharedValue.data;
    }
    return { valid: true, data: newObj };
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) {
      return { valid: false, mergeErrorPath: [] };
    }
    const newArray = [];
    for (let index = 0;index < a.length; index++) {
      const itemA = a[index];
      const itemB = b[index];
      const sharedValue = mergeValues(itemA, itemB);
      if (!sharedValue.valid) {
        return {
          valid: false,
          mergeErrorPath: [index, ...sharedValue.mergeErrorPath]
        };
      }
      newArray.push(sharedValue.data);
    }
    return { valid: true, data: newArray };
  }
  return { valid: false, mergeErrorPath: [] };
}
function handleIntersectionResults(result, left, right) {
  const unrecKeys = new Map;
  let unrecIssue;
  const keyIssues = new Map;
  const collect = (iss, side) => {
    let keys;
    if (iss.code === "unrecognized_keys" && !iss.path?.length) {
      unrecIssue ?? (unrecIssue = iss);
      keys = iss.keys;
    } else if (iss.code === "invalid_key" && iss.origin === "record" && iss.path?.length === 1) {
      const k = String(iss.path[0]);
      if (!keyIssues.has(k))
        keyIssues.set(k, iss);
      keys = [k];
    } else {
      return false;
    }
    for (const k of keys) {
      if (!unrecKeys.has(k))
        unrecKeys.set(k, {});
      unrecKeys.get(k)[side] = true;
    }
    return true;
  };
  for (const iss of left.issues) {
    if (!collect(iss, "l"))
      result.issues.push(iss);
  }
  for (const iss of right.issues) {
    if (!collect(iss, "r"))
      result.issues.push(iss);
  }
  const bothKeys = [...unrecKeys].filter(([, f]) => f.l && f.r).map(([k]) => k);
  if (bothKeys.length) {
    const aggregated = unrecIssue ? bothKeys.filter((k) => unrecIssue.keys.includes(k)) : [];
    if (aggregated.length)
      result.issues.push({ ...unrecIssue, keys: aggregated });
    for (const k of bothKeys) {
      if (!aggregated.includes(k) && keyIssues.has(k))
        result.issues.push(keyIssues.get(k));
    }
  }
  const merged = mergeValues(left.value, right.value);
  if (!merged.valid) {
    if (aborted(result))
      return result;
    throw new Error(`Unmergable intersection. Error path: ` + `${JSON.stringify(merged.mergeErrorPath)}`);
  }
  result.value = merged.data;
  return result;
}
var $ZodEnum = /* @__PURE__ */ $constructor("$ZodEnum", (inst, def) => {
  $ZodType.init(inst, def);
  const values = getEnumValues(def.entries);
  const valuesSet = new Set(values);
  inst._zod.values = valuesSet;
  defineLazyInternal(inst, "pattern", (zod) => {
    const patternValues = getEnumValues(zod.def.entries).filter((k) => propertyKeyTypes.has(typeof k));
    return new RegExp(patternValues.length ? `^(${patternValues.map((o) => escapeRegex(o.toString())).join("|")})$` : "^[^\\s\\S]$");
  });
  inst._zod.parse = (payload, _ctx) => {
    const input = payload.value;
    if (valuesSet.has(input)) {
      return payload;
    }
    payload.issues.push({
      code: "invalid_value",
      values,
      input,
      inst
    });
    return payload;
  };
});
var $ZodLiteral = /* @__PURE__ */ $constructor("$ZodLiteral", (inst, def) => {
  $ZodType.init(inst, def);
  const values = new Set(def.values);
  inst._zod.values = values;
  defineLazyInternal(inst, "pattern", (zod) => {
    const vals = zod.def.values;
    return new RegExp(vals.length ? `^(${vals.map((o) => typeof o === "string" ? escapeRegex(o) : o ? escapeRegex(o.toString()) : String(o)).join("|")})$` : "^[^\\s\\S]$");
  });
  inst._zod.parse = (payload, _ctx) => {
    const input = payload.value;
    if (values.has(input)) {
      return payload;
    }
    payload.issues.push({
      code: "invalid_value",
      values: def.values,
      input,
      inst
    });
    return payload;
  };
});
var $ZodTransform = /* @__PURE__ */ $constructor("$ZodTransform", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.optin = "optional";
  globalConfig.memoizer?.guard(inst);
  inst._zod.parse = (payload, ctx) => {
    if (ctx.direction === "backward") {
      throw new $ZodEncodeError(inst.constructor.name);
    }
    const _out = def.transform(payload.value, payload);
    if (ctx.async) {
      const output = _out instanceof Promise ? _out : Promise.resolve(_out);
      return output.then((output) => {
        payload.value = output;
        return payload;
      });
    }
    if (_out instanceof Promise) {
      throw new $ZodAsyncError;
    }
    payload.value = _out;
    return payload;
  };
});
function handleOptionalResult(payload, result) {
  payload.value = result.issues.length ? undefined : result.value;
  return payload;
}
var $ZodOptional = /* @__PURE__ */ $constructor("$ZodOptional", (inst, def) => {
  $ZodType.init(inst, def);
  defineLazyInternal(inst, "optin", (zod) => zod.def.innerType._zod.optin === "defaulted" ? "defaulted" : "optional");
  inst._zod.optout = "optional";
  defineLazyInternal(inst, "values", (zod) => {
    const values = zod.def.innerType._zod.values;
    return values ? new Set([...values, undefined]) : undefined;
  });
  defineLazyInternal(inst, "pattern", (zod) => {
    const pattern = zod.def.innerType._zod.pattern;
    return pattern ? new RegExp(`^(${cleanRegex(pattern.source)})?$`) : undefined;
  });
  inst._zod.parse = (payload, ctx) => {
    if (payload.value === undefined) {
      if (def.innerType._zod.optin !== "defaulted")
        return payload;
      const result = def.innerType._zod.run({ value: payload.value, issues: [] }, ctx);
      if (result instanceof Promise)
        return result.then((result) => handleOptionalResult(payload, result));
      return handleOptionalResult(payload, result);
    }
    return def.innerType._zod.run(payload, ctx);
  };
});
var $ZodExactOptional = /* @__PURE__ */ $constructor("$ZodExactOptional", (inst, def) => {
  $ZodOptional.init(inst, def);
  defineLazyInternal(inst, "values", (zod) => zod.def.innerType._zod.values);
  defineLazyInternal(inst, "pattern", (zod) => zod.def.innerType._zod.pattern);
  inst._zod.parse = (payload, ctx) => {
    return def.innerType._zod.run(payload, ctx);
  };
});
var $ZodNullable = /* @__PURE__ */ $constructor("$ZodNullable", (inst, def) => {
  $ZodType.init(inst, def);
  defineLazyInternal(inst, "optin", (zod) => zod.def.innerType._zod.optin);
  defineLazyInternal(inst, "optout", (zod) => zod.def.innerType._zod.optout);
  defineLazyInternal(inst, "pattern", (zod) => {
    const pattern = zod.def.innerType._zod.pattern;
    return pattern ? new RegExp(`^(${cleanRegex(pattern.source)}|null)$`) : undefined;
  });
  defineLazyInternal(inst, "values", (zod) => {
    return zod.def.innerType._zod.values ? new Set([...zod.def.innerType._zod.values, null]) : undefined;
  });
  inst._zod.parse = (payload, ctx) => {
    if (payload.value === null)
      return payload;
    return def.innerType._zod.run(payload, ctx);
  };
});
var $ZodDefault = /* @__PURE__ */ $constructor("$ZodDefault", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.optin = "defaulted";
  defineLazyInternal(inst, "values", (zod) => zod.def.innerType._zod.values);
  inst._zod.parse = (payload, ctx) => {
    if (ctx.direction === "backward") {
      return def.innerType._zod.run(payload, ctx);
    }
    if (payload.value === undefined) {
      payload.value = def.defaultValue;
      return payload;
    }
    const result = def.innerType._zod.run(payload, ctx);
    if (result instanceof Promise) {
      return result.then((result) => handleDefaultResult(result, def));
    }
    return handleDefaultResult(result, def);
  };
});
function handleDefaultResult(payload, def) {
  if (payload.value === undefined) {
    payload.value = def.defaultValue;
  }
  return payload;
}
var $ZodPrefault = /* @__PURE__ */ $constructor("$ZodPrefault", (inst, def) => {
  $ZodType.init(inst, def);
  inst._zod.optin = "defaulted";
  defineLazyInternal(inst, "values", (zod) => zod.def.innerType._zod.values);
  inst._zod.parse = (payload, ctx) => {
    if (ctx.direction === "backward") {
      return def.innerType._zod.run(payload, ctx);
    }
    if (payload.value === undefined) {
      payload.value = def.defaultValue;
    }
    return def.innerType._zod.run(payload, ctx);
  };
});
var $ZodNonOptional = /* @__PURE__ */ $constructor("$ZodNonOptional", (inst, def) => {
  $ZodType.init(inst, def);
  defineLazyInternal(inst, "values", (zod) => {
    const v = zod.def.innerType._zod.values;
    return v ? new Set([...v].filter((x) => x !== undefined)) : undefined;
  });
  inst._zod.parse = (payload, ctx) => {
    const result = def.innerType._zod.run(payload, ctx);
    if (result instanceof Promise) {
      return result.then((result) => handleNonOptionalResult(result, inst));
    }
    return handleNonOptionalResult(result, inst);
  };
});
function handleNonOptionalResult(payload, inst) {
  if (!payload.issues.length && payload.value === undefined) {
    payload.issues.push({
      code: "invalid_type",
      expected: "nonoptional",
      input: payload.value,
      inst
    });
  }
  return payload;
}
function handleCatchResult(payload, result, def, ctx) {
  if (!result.issues.length) {
    payload.value = result.value;
    if (result.memo)
      payload.memo = true;
    return payload;
  }
  payload.value = def.catchValue({
    ...result,
    value: payload.value,
    error: {
      issues: result.issues.map((iss) => finalizeIssue(iss, ctx, config()))
    },
    input: payload.value
  });
  return payload;
}
var $ZodCatch = /* @__PURE__ */ $constructor("$ZodCatch", (inst, def) => {
  $ZodType.init(inst, def);
  defineLazyInternal(inst, "optin", (zod) => zod.def.innerType._zod.optin === "defaulted" ? "defaulted" : "optional");
  defineLazyInternal(inst, "optout", (zod) => zod.def.innerType._zod.optout);
  defineLazyInternal(inst, "values", (zod) => zod.def.innerType._zod.values);
  inst._zod.parse = (payload, ctx) => {
    if (ctx.direction === "backward") {
      return def.innerType._zod.run(payload, ctx);
    }
    const result = def.innerType._zod.run({ value: payload.value, issues: [] }, ctx);
    if (result instanceof Promise) {
      return result.then((result) => handleCatchResult(payload, result, def, ctx));
    }
    return handleCatchResult(payload, result, def, ctx);
  };
});
var $ZodPipe = /* @__PURE__ */ $constructor("$ZodPipe", (inst, def) => {
  $ZodType.init(inst, def);
  defineLazyInternal(inst, "values", (zod) => zod.def.in._zod.values);
  defineLazyInternal(inst, "optin", (zod) => zod.def.in._zod.optin);
  defineLazyInternal(inst, "optout", (zod) => zod.def.out._zod.optout);
  defineLazyInternal(inst, "propValues", (zod) => zod.def.in._zod.propValues);
  inst._zod.parse = (payload, ctx) => {
    if (ctx.direction === "backward") {
      const right = def.out._zod.run(payload, ctx);
      if (right instanceof Promise) {
        return right.then((right) => handlePipeResult(right, def.in, ctx));
      }
      return handlePipeResult(right, def.in, ctx);
    }
    const left = def.in._zod.run(payload, ctx);
    if (left instanceof Promise) {
      return left.then((left) => handlePipeResult(left, def.out, ctx));
    }
    return handlePipeResult(left, def.out, ctx);
  };
});
function handlePipeResult(left, next, ctx) {
  if (left.issues.some((iss) => iss.code !== "unrecognized_keys")) {
    left.aborted = true;
    return left;
  }
  return next._zod.run({ value: left.value, issues: left.issues }, ctx);
}
var $ZodReadonly = /* @__PURE__ */ $constructor("$ZodReadonly", (inst, def) => {
  $ZodType.init(inst, def);
  defineLazyInternal(inst, "propValues", (zod) => zod.def.innerType._zod.propValues);
  defineLazyInternal(inst, "values", (zod) => zod.def.innerType._zod.values);
  defineLazyInternal(inst, "optin", (zod) => zod.def.innerType?._zod?.optin);
  defineLazyInternal(inst, "optout", (zod) => zod.def.innerType?._zod?.optout);
  inst._zod.parse = (payload, ctx) => {
    if (ctx.direction === "backward") {
      return def.innerType._zod.run(payload, ctx);
    }
    const result = def.innerType._zod.run(payload, ctx);
    if (result instanceof Promise) {
      return result.then(handleReadonlyResult);
    }
    return handleReadonlyResult(result);
  };
});
function handleReadonlyResult(payload) {
  if (!payload.memo)
    payload.value = Object.freeze(payload.value);
  return payload;
}
var $ZodCustom = /* @__PURE__ */ $constructor("$ZodCustom", (inst, def) => {
  $ZodCheck.init(inst, def);
  $ZodType.init(inst, def);
  inst._zod.parse = (payload, _) => {
    return payload;
  };
  inst._zod.check = (payload) => {
    const input = payload.value;
    const r = def.fn(input);
    if (r instanceof Promise) {
      return r.then((r) => handleRefineResult(r, payload, input, inst));
    }
    handleRefineResult(r, payload, input, inst);
    return;
  };
});
function handleRefineResult(result, payload, input, inst) {
  if (!result) {
    const _iss = {
      code: "custom",
      input,
      inst,
      path: [...inst._zod.def.path ?? []],
      continue: !inst._zod.def.abort
    };
    if (inst._zod.def.params)
      _iss.params = inst._zod.def.params;
    payload.issues.push(issue(_iss));
  }
}
// node_modules/zod/v4/core/memoizer.js
class $ZodCyclicError extends Error {
  constructor() {
    super(`Cannot parse a reference cycle that closes through a transform`);
    this.name = "ZodCyclicError";
  }
}
var STATE = "~memo";
var NO_ISSUES = [];
function isRef(value) {
  return value !== null && typeof value === "object";
}
function cloneIssues(issues) {
  return issues.map((iss) => iss.path ? { ...iss, path: iss.path.slice() } : { ...iss });
}
var recursive = /* @__PURE__ */ new WeakMap;
var NONE = 0;
var ASSUMED = 1;
var PROVEN = 2;
function isRecursive(inst, stack, resolve) {
  const cached = recursive.get(inst);
  if (cached !== undefined)
    return cached ? PROVEN : NONE;
  if (stack.has(inst))
    return PROVEN;
  stack.add(inst);
  let result = NONE;
  const check = (child) => {
    if (result !== PROVEN && child?._zod) {
      const answer = isRecursive(child, stack, resolve);
      if (answer > result)
        result = answer;
    }
  };
  const shape = (sh, spread) => {
    let answer = NONE;
    for (const key of Reflect.ownKeys(sh)) {
      const desc = Object.getOwnPropertyDescriptor(sh, key);
      if (spread && !desc.enumerable)
        continue;
      const child = desc.get ? ASSUMED : desc.value?._zod ? isRecursive(desc.value, stack, resolve) : NONE;
      if (child > answer)
        answer = child;
    }
    return answer;
  };
  const merge = (answer) => {
    if (answer > result)
      result = answer;
  };
  const def = inst._zod.def;
  const kind = def.type;
  switch (kind) {
    case "object": {
      const raw = rawShape(def);
      merge(raw ? shape(raw, true) : ASSUMED);
      check(def.catchall);
      break;
    }
    case "array":
      check(def.element);
      break;
    case "tuple":
      for (const el of def.items)
        check(el);
      check(def.rest);
      break;
    case "record":
    case "map":
      check(def.keyType);
      check(def.valueType);
      break;
    case "set":
      check(def.valueType);
      break;
    case "union":
      for (const el of def.options)
        check(el);
      break;
    case "intersection":
      check(def.left);
      check(def.right);
      break;
    case "optional":
    case "nullable":
    case "default":
    case "prefault":
    case "catch":
    case "readonly":
    case "nonoptional":
    case "promise":
    case "success":
      check(def.innerType);
      break;
    case "pipe":
      check(def.in);
      check(def.out);
      break;
    case "function":
      check(def.input);
      check(def.output);
      break;
    case "lazy": {
      const inner = def._cachedInner ?? (resolve ? inst._zod.innerType : undefined);
      merge(inner ? isRecursive(inner, stack, false) : ASSUMED);
      break;
    }
    case "template_literal":
    case "string":
    case "number":
    case "int":
    case "boolean":
    case "bigint":
    case "symbol":
    case "undefined":
    case "null":
    case "void":
    case "never":
    case "any":
    case "unknown":
    case "date":
    case "nan":
    case "enum":
    case "literal":
    case "file":
    case "transform":
    case "custom":
      break;
    default: {
      for (const key in def) {
        const desc = Object.getOwnPropertyDescriptor(def, key);
        if (!desc || desc.get)
          continue;
        const value = desc.value;
        if (!value || typeof value !== "object")
          continue;
        if (value._zod)
          check(value);
        else if (Array.isArray(value))
          for (const el of value)
            check(el);
      }
    }
  }
  stack.delete(inst);
  return settle(inst, result);
}
function settle(inst, answer) {
  if (answer !== ASSUMED)
    recursive.set(inst, answer === PROVEN);
  return answer;
}
function bucketFor(state, inst) {
  let bucket = state.buckets.get(inst);
  if (!bucket) {
    bucket = new WeakMap;
    state.buckets.set(inst, bucket);
  }
  return bucket;
}
var handoff;
var open = [];
var memo = {
  alloc(_inst, payload, empty) {
    const bucket = handoff;
    if (!bucket)
      return empty;
    handoff = undefined;
    const entry = { value: empty, issues: null };
    bucket.set(payload.value, entry);
    open.push(entry);
    return empty;
  },
  guard(inst) {
    var _a;
    (_a = inst._zod).deferred ?? (_a.deferred = []);
    inst._zod.deferred.push(() => {
      const base = inst._zod.parse;
      const wrapped = (payload, ctx) => {
        if (ctx.direction !== "backward" && isBackEdge(ctx, payload.value))
          throw new $ZodCyclicError;
        return base(payload, ctx);
      };
      inst._zod.parse = wrapped;
      if (inst._zod.run === base)
        inst._zod.run = wrapped;
    });
  },
  attach(inst) {
    var _a;
    let isRecursiveInst;
    let rechecked = false;
    let lastCtx;
    let lastBucket;
    (_a = inst._zod).deferred ?? (_a.deferred = []);
    inst._zod.deferred.push(() => {
      const base = inst._zod.parse;
      const wrapped = (payload, ctx) => {
        if (isRecursiveInst === undefined) {
          const walked = isRecursive(inst, new Set, false);
          if (walked === NONE) {
            inst._zod.parse = base;
            if (inst._zod.run === wrapped)
              inst._zod.run = base;
            return base(payload, ctx);
          }
          if (walked === PROVEN || rechecked)
            isRecursiveInst = true;
          else
            rechecked = true;
        }
        const input = payload.value;
        if (!isRef(input))
          return base(payload, ctx);
        let state = ctx[STATE];
        if (!state) {
          state = { buckets: new WeakMap, backEdges: undefined };
          ctx[STATE] = state;
        }
        let bucket;
        if (lastCtx === ctx) {
          bucket = lastBucket;
        } else {
          bucket = bucketFor(state, inst);
          lastCtx = ctx;
          lastBucket = bucket;
        }
        const hit = bucket.get(input);
        if (hit) {
          payload.value = hit.value;
          if (hit.issues) {
            if (hit.issues.length)
              payload.issues.push(...cloneIssues(hit.issues));
          } else {
            payload.memo = true;
            state.backEdges ?? (state.backEdges = new WeakSet);
            state.backEdges.add(hit.value);
          }
          return payload;
        }
        handoff = bucket;
        const depth = open.length;
        const result = base(payload, ctx);
        handoff = undefined;
        const entry = open.length > depth ? open.pop() : undefined;
        if (result instanceof Promise) {
          return result.then((r) => {
            if (entry)
              entry.issues = r.issues.length ? cloneIssues(r.issues) : NO_ISSUES;
            return r;
          });
        }
        if (entry)
          entry.issues = result.issues.length ? cloneIssues(result.issues) : NO_ISSUES;
        return result;
      };
      inst._zod.parse = wrapped;
      if (inst._zod.run === base)
        inst._zod.run = wrapped;
    });
  }
};
function memoizer() {
  return memo;
}
function isBackEdge(ctx, value) {
  const backEdges = ctx[STATE]?.backEdges;
  return backEdges !== undefined && isRef(value) && backEdges.has(value);
}
// node_modules/zod/v4/locales/en.js
var error = () => {
  const Sizable = {
    string: { unit: "characters", verb: "to have" },
    file: { unit: "bytes", verb: "to have" },
    array: { unit: "items", verb: "to have" },
    set: { unit: "items", verb: "to have" },
    map: { unit: "entries", verb: "to have" }
  };
  function getSizing(origin) {
    return Sizable[origin] ?? null;
  }
  const FormatDictionary = {
    regex: "input",
    email: "email address",
    url: "URL",
    emoji: "emoji",
    uuid: "UUID",
    uuidv4: "UUIDv4",
    uuidv6: "UUIDv6",
    nanoid: "nanoid",
    guid: "GUID",
    cuid: "cuid",
    cuid2: "cuid2",
    ulid: "ULID",
    xid: "XID",
    ksuid: "KSUID",
    datetime: "ISO datetime",
    date: "ISO date",
    time: "ISO time",
    duration: "ISO duration",
    ipv4: "IPv4 address",
    ipv6: "IPv6 address",
    mac: "MAC address",
    cidrv4: "IPv4 range",
    cidrv6: "IPv6 range",
    base64: "base64-encoded string",
    base64url: "base64url-encoded string",
    json_string: "JSON string",
    e164: "E.164 number",
    currency_code: "currency code",
    credit_card: "credit card number",
    iban: "IBAN",
    jwt: "JWT",
    template_literal: "input"
  };
  const TypeDictionary = {
    nan: "NaN"
  };
  function getTypeName(type, input) {
    if (type === "number" && typeof input === "number" && !Number.isFinite(input)) {
      return String(input);
    }
    return TypeDictionary[type] ?? type;
  }
  return (issue) => {
    switch (issue.code) {
      case "invalid_type": {
        const expected = getTypeName(issue.expected);
        const receivedType = parsedType(issue.input);
        const received = getTypeName(receivedType, issue.input);
        return `Invalid input: expected ${expected}, received ${received}`;
      }
      case "invalid_value":
        if (issue.values.length === 1)
          return `Invalid input: expected ${stringifyPrimitive(issue.values[0])}`;
        return `Invalid option: expected one of ${joinValues(issue.values, "|")}`;
      case "too_big": {
        const adj = issue.exact ? "exactly " : issue.inclusive ? "<=" : "<";
        const sizing = getSizing(issue.origin);
        if (sizing)
          return `Too big: expected ${issue.origin ?? "value"} to have ${adj}${issue.maximum.toString()} ${sizing.unit ?? "elements"}`;
        return `Too big: expected ${issue.origin ?? "value"} to be ${adj}${issue.maximum.toString()}`;
      }
      case "too_small": {
        const adj = issue.exact ? "exactly " : issue.inclusive ? ">=" : ">";
        const sizing = getSizing(issue.origin);
        if (sizing) {
          return `Too small: expected ${issue.origin} to have ${adj}${issue.minimum.toString()} ${sizing.unit}`;
        }
        return `Too small: expected ${issue.origin} to be ${adj}${issue.minimum.toString()}`;
      }
      case "invalid_format": {
        const _issue = issue;
        if (_issue.format === "starts_with") {
          return `Invalid string: must start with "${_issue.prefix}"`;
        }
        if (_issue.format === "ends_with")
          return `Invalid string: must end with "${_issue.suffix}"`;
        if (_issue.format === "includes")
          return `Invalid string: must include "${_issue.includes}"`;
        if (_issue.format === "regex")
          return `Invalid string: must match pattern ${_issue.pattern}`;
        return `Invalid ${FormatDictionary[_issue.format] ?? issue.format}`;
      }
      case "not_multiple_of":
        return `Invalid number: must be a multiple of ${issue.divisor}`;
      case "unrecognized_keys":
        return `Unrecognized key${issue.keys.length > 1 ? "s" : ""}: ${joinValues(issue.keys, ", ")}`;
      case "invalid_key":
        return `Invalid key in ${issue.origin}`;
      case "invalid_union":
        if (issue.options && Array.isArray(issue.options) && issue.options.length > 0) {
          const opts = issue.options.map((o) => `'${o}'`).join(" | ");
          return `Invalid discriminator value. Expected ${opts}`;
        }
        if (issue.inclusive === false) {
          return "Invalid input: more than one option matched";
        }
        return "Invalid input";
      case "invalid_element":
        return `Invalid value in ${issue.origin}`;
      default:
        return `Invalid input`;
    }
  };
};
function en_default() {
  return {
    localeError: error()
  };
}
// node_modules/zod/v4/core/registries.js
var _a2;
class $ZodRegistry {
  constructor() {
    this._map = new WeakMap;
    this._idmap = new Map;
  }
  add(schema, ..._meta) {
    const meta = _meta[0];
    this._map.set(schema, meta);
    if (meta && typeof meta === "object" && "id" in meta) {
      this._idmap.set(meta.id, schema);
    }
    return this;
  }
  clear() {
    this._map = new WeakMap;
    this._idmap = new Map;
    return this;
  }
  remove(schema) {
    const meta = this._map.get(schema);
    if (meta && typeof meta === "object" && "id" in meta) {
      this._idmap.delete(meta.id);
    }
    this._map.delete(schema);
    return this;
  }
  get(schema) {
    const p = schema._zod.parent;
    if (p) {
      const pm = { ...this.get(p) ?? {} };
      delete pm.id;
      const f = { ...pm, ...this._map.get(schema) };
      return Object.keys(f).length ? f : undefined;
    }
    return this._map.get(schema);
  }
  has(schema) {
    return this._map.has(schema);
  }
}
function registry() {
  return new $ZodRegistry;
}
(_a2 = globalThis).__zod_globalRegistry ?? (_a2.__zod_globalRegistry = registry());
var globalRegistry = globalThis.__zod_globalRegistry;
// node_modules/zod/v4/core/api.js
function snapshotChecks(def) {
  if (def.checks)
    def.checks = [...def.checks];
  return def;
}
function _string(Class, params) {
  return new Class(snapshotChecks({ type: "string", ...normalizeParams(params) }));
}
function _email(Class, params) {
  return new Class({
    type: "string",
    format: "email",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _guid(Class, params) {
  return new Class({
    type: "string",
    format: "guid",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _uuid(Class, params) {
  return new Class({
    type: "string",
    format: "uuid",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _uuidv4(Class, params) {
  return new Class({
    type: "string",
    format: "uuid",
    check: "string_format",
    abort: false,
    version: "v4",
    ...normalizeParams(params)
  });
}
function _uuidv6(Class, params) {
  return new Class({
    type: "string",
    format: "uuid",
    check: "string_format",
    abort: false,
    version: "v6",
    ...normalizeParams(params)
  });
}
function _uuidv7(Class, params) {
  return new Class({
    type: "string",
    format: "uuid",
    check: "string_format",
    abort: false,
    version: "v7",
    ...normalizeParams(params)
  });
}
function _url(Class, params) {
  return new Class({
    type: "string",
    format: "url",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _emoji2(Class, params) {
  return new Class({
    type: "string",
    format: "emoji",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _nanoid(Class, params) {
  return new Class({
    type: "string",
    format: "nanoid",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _cuid(Class, params) {
  return new Class({
    type: "string",
    format: "cuid",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _cuid2(Class, params) {
  return new Class({
    type: "string",
    format: "cuid2",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _ulid(Class, params) {
  return new Class({
    type: "string",
    format: "ulid",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _xid(Class, params) {
  return new Class({
    type: "string",
    format: "xid",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _ksuid(Class, params) {
  return new Class({
    type: "string",
    format: "ksuid",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _ipv4(Class, params) {
  return new Class({
    type: "string",
    format: "ipv4",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _ipv6(Class, params) {
  return new Class({
    type: "string",
    format: "ipv6",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _cidrv4(Class, params) {
  return new Class({
    type: "string",
    format: "cidrv4",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _cidrv6(Class, params) {
  return new Class({
    type: "string",
    format: "cidrv6",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _base64(Class, params) {
  return new Class({
    type: "string",
    format: "base64",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _base64url(Class, params) {
  return new Class({
    type: "string",
    format: "base64url",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _e164(Class, params) {
  return new Class({
    type: "string",
    format: "e164",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _jwt(Class, params) {
  return new Class({
    type: "string",
    format: "jwt",
    check: "string_format",
    abort: false,
    ...normalizeParams(params)
  });
}
function _isoDateTime(Class, params) {
  return new Class({
    type: "string",
    format: "datetime",
    check: "string_format",
    offset: false,
    local: false,
    precision: null,
    ...normalizeParams(params)
  });
}
function _isoDate(Class, params) {
  return new Class({
    type: "string",
    format: "date",
    check: "string_format",
    ...normalizeParams(params)
  });
}
function _isoTime(Class, params) {
  return new Class({
    type: "string",
    format: "time",
    check: "string_format",
    precision: null,
    ...normalizeParams(params)
  });
}
function _isoDuration(Class, params) {
  return new Class({
    type: "string",
    format: "duration",
    check: "string_format",
    ...normalizeParams(params)
  });
}
function _number(Class, params) {
  return new Class(snapshotChecks({ type: "number", checks: [], ...normalizeParams(params) }));
}
function _int(Class, params) {
  return new Class({
    type: "number",
    check: "number_format",
    abort: false,
    format: "safeint",
    ...normalizeParams(params)
  });
}
function _boolean(Class, params) {
  return new Class({
    type: "boolean",
    ...normalizeParams(params)
  });
}
function _unknown(Class) {
  return new Class({
    type: "unknown"
  });
}
function _never(Class, params) {
  return new Class({
    type: "never",
    ...normalizeParams(params)
  });
}
function _lt(value, params) {
  return new $ZodCheckLessThan({
    check: "less_than",
    ...normalizeParams(params),
    value,
    inclusive: false
  });
}
function _lte(value, params) {
  return new $ZodCheckLessThan({
    check: "less_than",
    ...normalizeParams(params),
    value,
    inclusive: true
  });
}
function _gt(value, params) {
  return new $ZodCheckGreaterThan({
    check: "greater_than",
    ...normalizeParams(params),
    value,
    inclusive: false
  });
}
function _gte(value, params) {
  return new $ZodCheckGreaterThan({
    check: "greater_than",
    ...normalizeParams(params),
    value,
    inclusive: true
  });
}
function _multipleOf(value, params) {
  return new $ZodCheckMultipleOf({
    check: "multiple_of",
    ...normalizeParams(params),
    value
  });
}
function _maxLength(maximum, params) {
  const ch = new $ZodCheckMaxLength({
    check: "max_length",
    ...normalizeParams(params),
    maximum
  });
  return ch;
}
function _minLength(minimum, params) {
  return new $ZodCheckMinLength({
    check: "min_length",
    ...normalizeParams(params),
    minimum
  });
}
function _length(length, params) {
  return new $ZodCheckLengthEquals({
    check: "length_equals",
    ...normalizeParams(params),
    length
  });
}
function _regex(pattern, params) {
  return new $ZodCheckRegex({
    check: "string_format",
    format: "regex",
    ...normalizeParams(params),
    pattern
  });
}
function _lowercase(params) {
  return new $ZodCheckLowerCase({
    check: "string_format",
    format: "lowercase",
    ...normalizeParams(params)
  });
}
function _uppercase(params) {
  return new $ZodCheckUpperCase({
    check: "string_format",
    format: "uppercase",
    ...normalizeParams(params)
  });
}
function _includes(includes, params) {
  return new $ZodCheckIncludes({
    check: "string_format",
    format: "includes",
    ...normalizeParams(params),
    includes
  });
}
function _startsWith(prefix, params) {
  return new $ZodCheckStartsWith({
    check: "string_format",
    format: "starts_with",
    ...normalizeParams(params),
    prefix
  });
}
function _endsWith(suffix, params) {
  return new $ZodCheckEndsWith({
    check: "string_format",
    format: "ends_with",
    ...normalizeParams(params),
    suffix
  });
}
function _overwrite(tx) {
  return new $ZodCheckOverwrite({
    check: "overwrite",
    tx
  });
}
function _normalize(form) {
  return _overwrite((input) => input.normalize(form));
}
function _trim() {
  return _overwrite((input) => input.trim());
}
function _toLowerCase() {
  return _overwrite((input) => input.toLowerCase());
}
function _toUpperCase() {
  return _overwrite((input) => input.toUpperCase());
}
function _slugify() {
  return _overwrite((input) => slugify(input));
}
function _array(Class, element, params) {
  return new Class({
    type: "array",
    element,
    ...normalizeParams(params)
  });
}
function _refine(Class, fn, _params) {
  const schema = new Class({
    type: "custom",
    check: "custom",
    fn,
    ...normalizeParams(_params)
  });
  return schema;
}
function _superRefine(fn, params) {
  const ch = _check((payload) => {
    payload.addIssue = (issue2) => {
      if (typeof issue2 === "string") {
        payload.issues.push(issue(issue2, payload.value, ch._zod.def));
      } else {
        const _issue = issue2;
        if (_issue.fatal)
          _issue.continue = false;
        _issue.code ?? (_issue.code = "custom");
        if (!("input" in _issue))
          _issue.input = payload.value;
        _issue.inst ?? (_issue.inst = ch);
        _issue.continue ?? (_issue.continue = !ch._zod.def.abort);
        payload.issues.push(issue(_issue));
      }
    };
    return fn(payload.value, payload);
  }, params);
  return ch;
}
function _check(fn, params) {
  const ch = new $ZodCheck({
    check: "custom",
    ...normalizeParams(params)
  });
  ch._zod.check = fn;
  return ch;
}
// node_modules/zod/v4/core/to-json-schema.js
function assignProps(target, ...sources) {
  for (const source of sources) {
    for (const key of Reflect.ownKeys(source)) {
      if (Object.prototype.propertyIsEnumerable.call(source, key)) {
        assignProp(target, key, source[key]);
      }
    }
  }
  return target;
}
function initializeContext(params) {
  let target = params?.target ?? "draft-2020-12";
  if (target === "draft-4")
    target = "draft-04";
  if (target === "draft-7")
    target = "draft-07";
  return {
    processors: params.processors ?? {},
    metadataRegistry: params?.metadata ?? globalRegistry,
    target,
    unrepresentable: params?.unrepresentable ?? "throw",
    override: params?.override ?? (() => {}),
    io: params?.io ?? "output",
    counter: 0,
    seen: new Map,
    sharedDefsExtractedFor: undefined,
    sharedEmitDoneFor: undefined,
    cycles: params?.cycles ?? "ref",
    reused: params?.reused ?? "inline",
    intersections: [],
    deferred: [],
    external: params?.external ?? undefined
  };
}
function handleUnrepresentable(schema, ctx, json, params, message) {
  const result = typeof ctx.unrepresentable === "function" ? ctx.unrepresentable({ zodSchema: schema, path: params.path, message }) : ctx.unrepresentable;
  if (result === "any")
    return false;
  if (result === undefined || result === "throw")
    throw new Error(message);
  Object.assign(json, result);
  return true;
}
function processSchema(schema, ctx, _params = { path: [], schemaPath: [] }) {
  var _a;
  const def = schema._zod.def;
  const seen = ctx.seen.get(schema);
  if (seen) {
    seen.count++;
    const isCycle = _params.schemaPath.includes(schema);
    if (isCycle) {
      seen.cycle = _params.path;
    }
    return seen.schema;
  }
  const result = { schema: {}, count: 1, cycle: undefined, path: _params.path };
  ctx.seen.set(schema, result);
  ctx.sharedDefsExtractedFor = undefined;
  ctx.sharedEmitDoneFor = undefined;
  const overrideSchema = schema._zod.toJSONSchema?.();
  if (overrideSchema) {
    result.schema = overrideSchema;
  } else {
    const params = {
      ..._params,
      schemaPath: [..._params.schemaPath, schema],
      path: _params.path
    };
    if (schema._zod.processJSONSchema) {
      schema._zod.processJSONSchema(ctx, result.schema, params);
    } else {
      const _json = result.schema;
      const processor = ctx.processors[def.type];
      if (!processor) {
        throw new Error(`[toJSONSchema]: Non-representable type encountered: ${def.type}`);
      }
      processor(schema, ctx, _json, params);
    }
    const parent = schema._zod.parent;
    if (parent) {
      if (!result.ref)
        result.ref = parent;
      processSchema(parent, ctx, params);
      ctx.seen.get(parent).isParent = true;
    }
  }
  const meta = ctx.metadataRegistry.get(schema);
  if (meta)
    assignProps(result.schema, meta);
  if (ctx.io === "input" && isTransforming(schema)) {
    delete result.schema.examples;
    delete result.schema.default;
  }
  if (ctx.io === "input" && "_prefault" in result.schema)
    (_a = result.schema).default ?? (_a.default = result.schema._prefault);
  delete result.schema._prefault;
  const _result = ctx.seen.get(schema);
  return _result.schema;
}
function encodeJSONPointerSegment(segment) {
  return segment.replace(/~/g, "~0").replace(/\//g, "~1");
}
function extractDefs(ctx, schema) {
  const root = ctx.seen.get(schema);
  if (!root)
    throw new Error("Unprocessed schema. This is a bug in Zod.");
  if (ctx.external && ctx.sharedDefsExtractedFor === ctx.external)
    return;
  const idToSchema = new Map;
  for (const entry of ctx.seen.entries()) {
    const id = ctx.metadataRegistry.get(entry[0])?.id;
    if (id) {
      const existing = idToSchema.get(id);
      if (existing && existing !== entry[0]) {
        throw new Error(`Duplicate schema id "${id}" detected during JSON Schema conversion. Two different schemas cannot share the same id when converted together.`);
      }
      idToSchema.set(id, entry[0]);
    }
  }
  const makeURI = (entry) => {
    const defsSegment = ctx.target === "draft-2020-12" ? "$defs" : "definitions";
    if (ctx.external) {
      const externalId = ctx.external.registry.get(entry[0])?.id;
      const uriGenerator = ctx.external.uri ?? ((id) => id);
      if (externalId) {
        return { ref: uriGenerator(externalId) };
      }
      const id = entry[1].defId ?? entry[1].schema.id ?? `schema${ctx.counter++}`;
      entry[1].defId = id;
      return { defId: id, ref: `${uriGenerator("__shared")}#/${defsSegment}/${encodeJSONPointerSegment(id)}` };
    }
    const uriPrefix = `#`;
    const defUriPrefix = `${uriPrefix}/${defsSegment}/`;
    if (entry[1] === root && !entry[1].schema.id) {
      return { ref: uriPrefix };
    }
    const defId = entry[1].schema.id ?? `__schema${ctx.counter++}`;
    return { defId, ref: defUriPrefix + encodeJSONPointerSegment(defId) };
  };
  const extractToDef = (entry) => {
    if (entry[1].schema.$ref) {
      return;
    }
    const seen = entry[1];
    const { ref, defId } = makeURI(entry);
    seen.def = { ...seen.schema };
    if (defId)
      seen.defId = defId;
    const schema = seen.schema;
    for (const key in schema) {
      delete schema[key];
    }
    schema.$ref = ref;
  };
  if (ctx.cycles === "throw") {
    for (const entry of ctx.seen.entries()) {
      const seen = entry[1];
      if (seen.cycle) {
        throw new Error("Cycle detected: " + `#/${seen.cycle?.join("/")}/<root>` + '\n\nSet the `cycles` parameter to `"ref"` to resolve cyclical schemas with defs.');
      }
    }
  }
  for (const entry of ctx.seen.entries()) {
    const seen = entry[1];
    if (schema === entry[0]) {
      extractToDef(entry);
      continue;
    }
    if (ctx.external) {
      const ext = ctx.external.registry.get(entry[0])?.id;
      if (schema !== entry[0] && ext) {
        extractToDef(entry);
        continue;
      }
    }
    const id = ctx.metadataRegistry.get(entry[0])?.id;
    if (id) {
      extractToDef(entry);
      continue;
    }
    if (seen.cycle) {
      extractToDef(entry);
      continue;
    }
    if (seen.count > 1) {
      if (ctx.reused === "ref") {
        extractToDef(entry);
      }
    }
  }
  if (ctx.external)
    ctx.sharedDefsExtractedFor = ctx.external;
}
function compactTypeUnion(schema) {
  const options = schema.anyOf;
  if (!Array.isArray(options) || options.length === 0 || schema.type !== undefined)
    return;
  const types = [];
  for (const option of options) {
    if (!option || typeof option !== "object")
      return;
    compactTypeUnion(option);
    const keys = Object.keys(option);
    if (keys.length !== 1 || keys[0] !== "type")
      return;
    const type = option.type;
    for (const member of Array.isArray(type) ? type : [type]) {
      if (typeof member !== "string")
        return;
      if (!types.includes(member))
        types.push(member);
    }
  }
  delete schema.anyOf;
  schema.type = types.length === 1 ? types[0] : types;
}
var FOLDABLE_KEYS = new Set(["type", "properties", "required", "additionalProperties"]);
var UNION_KEYS = ["oneOf", "anyOf"];
function undeclaredConstraint(member) {
  const extra = member.additionalProperties;
  if (extra === undefined || extra === false || typeof extra !== "object" || extra === null)
    return null;
  return Object.keys(extra).length ? extra : null;
}
function foldObjects(members) {
  const objects = [];
  for (const member of members) {
    if (typeof member !== "object" || member.type !== "object")
      return null;
    for (const key in member) {
      if (!FOLDABLE_KEYS.has(key))
        return null;
    }
    objects.push(member);
  }
  const properties = {};
  const required = new Set;
  for (const object of objects) {
    for (const key in object.properties) {
      if (Object.prototype.hasOwnProperty.call(properties, key))
        continue;
      const parts = [];
      for (const other of objects) {
        const part = other.properties?.[key] ?? undeclaredConstraint(other);
        if (part === null || part === undefined)
          continue;
        if (!parts.some((seen) => JSON.stringify(seen) === JSON.stringify(part)))
          parts.push(part);
      }
      const merged = parts.length === 1 ? parts[0] : foldObjects(parts) ?? { allOf: parts };
      assignProp(properties, key, merged);
    }
    for (const key of object.required ?? [])
      required.add(key);
  }
  const folded = { type: "object", properties };
  if (required.size)
    folded.required = [...required];
  if (objects.every((object) => object.additionalProperties === false)) {
    folded.additionalProperties = false;
  } else {
    const constraints = [];
    for (const object of objects) {
      const constraint = undeclaredConstraint(object);
      if (constraint && !constraints.some((seen) => JSON.stringify(seen) === JSON.stringify(constraint)))
        constraints.push(constraint);
    }
    if (constraints.length === 1)
      folded.additionalProperties = constraints[0];
    else if (constraints.length > 1)
      folded.additionalProperties = { allOf: constraints };
  }
  return folded;
}
function foldIntersection(json) {
  const allOf = json.allOf;
  if (!Array.isArray(allOf) || allOf.length < 2)
    return;
  for (const key of FOLDABLE_KEYS)
    if (key in json)
      return;
  const unions = allOf.filter((m) => UNION_KEYS.some((k) => Array.isArray(m[k])));
  let folded = null;
  if (!unions.length) {
    folded = foldObjects(allOf);
  } else {
    const union = unions[0];
    const keyword = UNION_KEYS.find((k) => Array.isArray(union[k]));
    if (Object.keys(union).length !== 1)
      return;
    const rest = allOf.filter((m) => m !== union);
    const branches = union[keyword].map((branch) => foldObjects([...rest, branch]));
    if (branches.some((b) => !b))
      return;
    folded = { [keyword]: branches };
  }
  if (!folded)
    return;
  delete json.allOf;
  assignProps(json, folded);
}
function finalize(ctx, schema) {
  const root = ctx.seen.get(schema);
  if (!root)
    throw new Error("Unprocessed schema. This is a bug in Zod.");
  const flattenRef = (zodSchema) => {
    const seen = ctx.seen.get(zodSchema);
    if (seen.ref === null)
      return;
    const schema = seen.def ?? seen.schema;
    const _cached = { ...schema };
    const ref = seen.ref;
    seen.ref = null;
    if (ref) {
      flattenRef(ref);
      const refSeen = ctx.seen.get(ref);
      const refSchema = refSeen.schema;
      if (refSchema.$ref && (ctx.target === "draft-07" || ctx.target === "draft-04" || ctx.target === "openapi-3.0")) {
        schema.allOf = schema.allOf ?? [];
        schema.allOf.push(refSchema);
      } else {
        assignProps(schema, refSchema);
      }
      assignProps(schema, _cached);
      const isParentRef = zodSchema._zod.parent === ref;
      if (isParentRef) {
        for (const key in schema) {
          if (key === "$ref" || key === "allOf")
            continue;
          if (!(key in _cached)) {
            delete schema[key];
          }
        }
      }
      if (refSchema.$ref && refSeen.def) {
        for (const key in schema) {
          if (key === "$ref" || key === "allOf")
            continue;
          if (key in refSeen.def && JSON.stringify(schema[key]) === JSON.stringify(refSeen.def[key])) {
            delete schema[key];
          }
        }
      }
    }
    const parent = zodSchema._zod.parent;
    if (parent && parent !== ref) {
      flattenRef(parent);
      const parentSeen = ctx.seen.get(parent);
      if (parentSeen?.schema.$ref) {
        schema.$ref = parentSeen.schema.$ref;
        if (parentSeen.def) {
          for (const key in schema) {
            if (key === "$ref" || key === "allOf")
              continue;
            if (key in parentSeen.def && JSON.stringify(schema[key]) === JSON.stringify(parentSeen.def[key])) {
              delete schema[key];
            }
          }
        }
      }
    }
    ctx.override({
      zodSchema,
      jsonSchema: schema,
      path: seen.path ?? []
    });
  };
  if (!ctx.external || ctx.sharedEmitDoneFor !== ctx.external) {
    for (const entry of [...ctx.seen.entries()].reverse()) {
      flattenRef(entry[0]);
    }
    if (ctx.target !== "openapi-3.0") {
      for (const entry of ctx.seen.entries()) {
        compactTypeUnion(entry[1].def ?? entry[1].schema);
      }
    }
    for (const rewrite of ctx.deferred)
      rewrite();
    if (ctx.intersections.length) {
      const carriers = new Map;
      for (const seen of ctx.seen.values()) {
        for (const json of [seen.schema, seen.def]) {
          const allOf = json?.allOf;
          if (!Array.isArray(allOf))
            continue;
          const existing = carriers.get(allOf);
          if (existing)
            existing.push(json);
          else
            carriers.set(allOf, [json]);
        }
      }
      for (const allOf of ctx.intersections) {
        for (const json of carriers.get(allOf) ?? [])
          foldIntersection(json);
      }
    }
  }
  const result = {};
  if (ctx.target === "draft-2020-12") {
    result.$schema = "https://json-schema.org/draft/2020-12/schema";
  } else if (ctx.target === "draft-07") {
    result.$schema = "http://json-schema.org/draft-07/schema#";
  } else if (ctx.target === "draft-04") {
    result.$schema = "http://json-schema.org/draft-04/schema#";
  } else if (ctx.target === "openapi-3.0") {}
  if (ctx.external?.uri) {
    const id = ctx.external.registry.get(schema)?.id;
    if (!id)
      throw new Error("Schema is missing an `id` property");
    result.$id = ctx.external.uri(id);
  }
  assignProps(result, root.defId ? root.schema : root.def ?? root.schema);
  const rootMetaId = ctx.metadataRegistry.get(schema)?.id;
  if (rootMetaId !== undefined && result.id === rootMetaId)
    delete result.id;
  const defs = ctx.external?.defs ?? {};
  if (!ctx.external || ctx.sharedEmitDoneFor !== ctx.external) {
    for (const entry of ctx.seen.entries()) {
      const seen = entry[1];
      if (seen.def && seen.defId) {
        if (seen.def.id === seen.defId)
          delete seen.def.id;
        assignProp(defs, seen.defId, seen.def);
      }
    }
  }
  if (ctx.external)
    ctx.sharedEmitDoneFor = ctx.external;
  if (ctx.external) {} else {
    if (Object.keys(defs).length > 0) {
      if (ctx.target === "draft-2020-12") {
        result.$defs = defs;
      } else {
        result.definitions = defs;
      }
    }
  }
  try {
    const finalized = JSON.parse(JSON.stringify(result));
    Object.defineProperty(finalized, "~standard", {
      value: {
        ...schema["~standard"],
        jsonSchema: {
          input: createStandardJSONSchemaMethod(schema, "input", ctx.processors),
          output: createStandardJSONSchemaMethod(schema, "output", ctx.processors)
        }
      },
      enumerable: false,
      writable: false
    });
    return finalized;
  } catch (_err) {
    throw new Error("Error converting schema to JSON.");
  }
}
function isTransforming(_schema, _ctx) {
  const ctx = _ctx ?? { seen: new Set };
  if (ctx.seen.has(_schema))
    return false;
  ctx.seen.add(_schema);
  const def = _schema._zod.def;
  if (def.type === "transform")
    return true;
  if (def.type === "array")
    return isTransforming(def.element, ctx);
  if (def.type === "set")
    return isTransforming(def.valueType, ctx);
  if (def.type === "lazy")
    return isTransforming(def.getter(), ctx);
  if (def.type === "promise" || def.type === "optional" || def.type === "nonoptional" || def.type === "nullable" || def.type === "readonly" || def.type === "default" || def.type === "prefault" || def.type === "catch") {
    return isTransforming(def.innerType, ctx);
  }
  if (def.type === "intersection") {
    return isTransforming(def.left, ctx) || isTransforming(def.right, ctx);
  }
  if (def.type === "record" || def.type === "map") {
    return isTransforming(def.keyType, ctx) || isTransforming(def.valueType, ctx);
  }
  if (def.type === "pipe") {
    if (_schema._zod.traits.has("$ZodCodec"))
      return true;
    return isTransforming(def.in, ctx) || isTransforming(def.out, ctx);
  }
  if (def.type === "object") {
    for (const key in def.shape) {
      if (isTransforming(def.shape[key], ctx))
        return true;
    }
    return false;
  }
  if (def.type === "union") {
    for (const option of def.options) {
      if (isTransforming(option, ctx))
        return true;
    }
    return false;
  }
  if (def.type === "tuple") {
    for (const item of def.items) {
      if (isTransforming(item, ctx))
        return true;
    }
    if (def.rest && isTransforming(def.rest, ctx))
      return true;
    return false;
  }
  return false;
}
var createToJSONSchemaMethod = (schema, processors = {}) => (params) => {
  const ctx = initializeContext({ ...params, processors });
  processSchema(schema, ctx);
  extractDefs(ctx, schema);
  return finalize(ctx, schema);
};
var createStandardJSONSchemaMethod = (schema, io, processors = {}) => (params) => {
  const { libraryOptions, target } = params ?? {};
  const ctx = initializeContext({ ...libraryOptions ?? {}, target, io, processors });
  processSchema(schema, ctx);
  extractDefs(ctx, schema);
  return finalize(ctx, schema);
};
// node_modules/zod/v4/core/json-schema-processors.js
var narrowMin = (agg, key, value) => {
  if (agg[key] === undefined || value > agg[key])
    agg[key] = value;
};
var narrowMax = (agg, key, value) => {
  if (agg[key] === undefined || value < agg[key])
    agg[key] = value;
};
var narrowBoth = (agg, value) => {
  narrowMin(agg, "minimum", value);
  narrowMax(agg, "maximum", value);
};
var addDivisor = (agg, value) => {
  agg.multipleOf ?? (agg.multipleOf = []);
  if (!agg.multipleOf.includes(value))
    agg.multipleOf.push(value);
};
var addPattern = (agg, pattern) => {
  agg.patterns ?? (agg.patterns = new Set);
  agg.patterns.add(pattern);
};
var intersectMime = (agg, mime) => {
  agg.mime = agg.mime ? agg.mime.filter((m) => mime.includes(m)) : [...mime];
};
var setFormat = (agg, format) => {
  agg.format = format;
  if (format.includes("int"))
    agg.isInt = true;
};
var minContributor = (agg, def) => narrowMin(agg, "minimum", def.minimum);
var maxContributor = (agg, def) => narrowMax(agg, "maximum", def.maximum);
var formatContributor = (ranges) => (agg, def) => {
  setFormat(agg, def.format);
  const [minimum, maximum] = ranges[def.format];
  narrowMin(agg, "minimum", minimum);
  narrowMax(agg, "maximum", maximum);
};
var contributors = {
  greater_than: (agg, def) => narrowMin(agg, def.inclusive ? "minimum" : "exclusiveMinimum", def.value),
  less_than: (agg, def) => narrowMax(agg, def.inclusive ? "maximum" : "exclusiveMaximum", def.value),
  multiple_of: (agg, def) => addDivisor(agg, def.value),
  number_format: formatContributor(NUMBER_FORMAT_RANGES),
  bigint_format: formatContributor(BIGINT_FORMAT_RANGES),
  min_length: minContributor,
  max_length: maxContributor,
  length_equals: (agg, def) => narrowBoth(agg, def.length),
  min_size: minContributor,
  max_size: maxContributor,
  size_equals: (agg, def) => narrowBoth(agg, def.size),
  string_format: (agg, def) => {
    setFormat(agg, def.format);
    if (def.pattern)
      addPattern(agg, def.pattern);
    if (def.format === "base64" || def.format === "base64url")
      agg.contentEncoding = def.format;
    if (def.local || def.precision === -1)
      agg.laxFormat = true;
  },
  mime_type: (agg, def) => intersectMime(agg, def.mime)
};
function aggregateChecks(schema) {
  const agg = {};
  const def = schema._zod.def;
  const list = schema._zod.traits.has("$ZodCheck") ? [schema, ...def.checks ?? []] : def.checks ?? [];
  for (const ch of list)
    contributors[ch._zod.def.check]?.(agg, ch._zod.def);
  const bag = schema._zod.bag;
  if (bag.minimum !== undefined)
    narrowMin(agg, "minimum", bag.minimum);
  if (bag.exclusiveMinimum !== undefined)
    narrowMin(agg, "exclusiveMinimum", bag.exclusiveMinimum);
  if (bag.maximum !== undefined)
    narrowMax(agg, "maximum", bag.maximum);
  if (bag.exclusiveMaximum !== undefined)
    narrowMax(agg, "exclusiveMaximum", bag.exclusiveMaximum);
  if (bag.multipleOf !== undefined)
    addDivisor(agg, bag.multipleOf);
  if (bag.format !== undefined) {
    agg.format ?? (agg.format = bag.format);
    if (bag.format.includes("int"))
      agg.isInt = true;
  }
  if (bag.mime)
    intersectMime(agg, bag.mime);
  for (const pattern of bag.patterns ?? [])
    addPattern(agg, pattern);
  return agg;
}
var formatMap = {
  guid: "uuid",
  url: "uri",
  datetime: "date-time",
  json_string: "json-string",
  regex: ""
};
var exactPatterns = new Map([
  [base64Charset, base64],
  [base64urlCharset, base64url]
]);
var exactPattern = (p) => exactPatterns.get(p) ?? p;
var stringProcessor = (schema, ctx, _json, _params) => {
  const json = _json;
  json.type = "string";
  const { minimum, maximum, format, patterns, contentEncoding, laxFormat } = aggregateChecks(schema);
  if (typeof minimum === "number")
    json.minLength = minimum;
  if (typeof maximum === "number")
    json.maxLength = maximum;
  if (format) {
    json.format = formatMap[format] ?? format;
    if (json.format === "")
      delete json.format;
    if (format === "time" || laxFormat) {
      delete json.format;
    }
  }
  if (contentEncoding)
    json.contentEncoding = contentEncoding;
  if (patterns && patterns.size > 0) {
    const patternList = [...patterns].map(exactPattern);
    if (patternList.length === 1)
      json.pattern = patternList[0].source;
    else if (patternList.length > 1) {
      json.allOf = [
        ...patternList.map((regex) => ({
          ...ctx.target === "draft-07" || ctx.target === "draft-04" || ctx.target === "openapi-3.0" ? { type: "string" } : {},
          pattern: regex.source
        }))
      ];
    }
  }
};
var numberProcessor = (schema, ctx, _json, params) => {
  const json = _json;
  const { minimum, maximum, multipleOf, exclusiveMaximum, exclusiveMinimum, isInt } = aggregateChecks(schema);
  json.type = isInt ? "integer" : "number";
  const exMin = typeof exclusiveMinimum === "number" && exclusiveMinimum >= (minimum ?? Number.NEGATIVE_INFINITY);
  const exMax = typeof exclusiveMaximum === "number" && exclusiveMaximum <= (maximum ?? Number.POSITIVE_INFINITY);
  const legacy = ctx.target === "draft-04" || ctx.target === "openapi-3.0";
  if (exMin) {
    if (legacy) {
      json.minimum = exclusiveMinimum;
      json.exclusiveMinimum = true;
    } else {
      json.exclusiveMinimum = exclusiveMinimum;
    }
  } else if (typeof minimum === "number") {
    json.minimum = minimum;
  }
  if (exMax) {
    if (legacy) {
      json.maximum = exclusiveMaximum;
      json.exclusiveMaximum = true;
    } else {
      json.exclusiveMaximum = exclusiveMaximum;
    }
  } else if (typeof maximum === "number") {
    json.maximum = maximum;
  }
  if (multipleOf) {
    const divisors = new Set;
    for (const divisor of multipleOf) {
      if (Number.isFinite(divisor) && divisor !== 0)
        divisors.add(Math.abs(divisor));
      else
        handleUnrepresentable(schema, ctx, json, params, `A multipleOf divisor of ${divisor} cannot be represented in JSON Schema`);
    }
    const [first, ...rest] = divisors;
    if (first !== undefined)
      json.multipleOf = first;
    if (rest.length)
      json.allOf = [...json.allOf ?? [], ...rest.map((m) => ({ multipleOf: m }))];
  }
};
var booleanProcessor = (_schema, _ctx, json, _params) => {
  json.type = "boolean";
};
var neverProcessor = (_schema, _ctx, json, _params) => {
  json.not = {};
};
var unknownProcessor = (_schema, _ctx, _json, _params) => {};
var enumProcessor = (schema, _ctx, json, _params) => {
  const def = schema._zod.def;
  const values = getEnumValues(def.entries);
  if (values.length === 0) {
    json.not = {};
    return;
  }
  if (values.every((v) => typeof v === "number"))
    json.type = "number";
  if (values.every((v) => typeof v === "string"))
    json.type = "string";
  json.enum = values;
};
var literalProcessor = (schema, ctx, json, params) => {
  const def = schema._zod.def;
  if (def.values.length === 0) {
    json.not = {};
    return;
  }
  const vals = [];
  for (const val of def.values) {
    if (val === undefined) {
      if (handleUnrepresentable(schema, ctx, json, params, "Literal `undefined` cannot be represented in JSON Schema"))
        return;
    } else if (typeof val === "bigint") {
      if (handleUnrepresentable(schema, ctx, json, params, "BigInt literals cannot be represented in JSON Schema"))
        return;
      vals.push(Number(val));
    } else {
      vals.push(val);
    }
  }
  if (vals.length === 0) {} else if (vals.length === 1) {
    const val = vals[0];
    json.type = val === null ? "null" : typeof val;
    if (ctx.target === "draft-04" || ctx.target === "openapi-3.0") {
      json.enum = [val];
    } else {
      json.const = val;
    }
  } else {
    if (vals.every((v) => typeof v === "number"))
      json.type = "number";
    if (vals.every((v) => typeof v === "string"))
      json.type = "string";
    if (vals.every((v) => typeof v === "boolean"))
      json.type = "boolean";
    if (vals.every((v) => v === null))
      json.type = "null";
    json.enum = vals;
  }
};
var customProcessor = (schema, ctx, json, params) => {
  handleUnrepresentable(schema, ctx, json, params, "Custom types cannot be represented in JSON Schema");
};
var transformProcessor = (schema, ctx, json, params) => {
  handleUnrepresentable(schema, ctx, json, params, "Transforms cannot be represented in JSON Schema");
};
var arrayProcessor = (schema, ctx, _json, params) => {
  const json = _json;
  const def = schema._zod.def;
  const { minimum, maximum } = aggregateChecks(schema);
  if (typeof minimum === "number")
    json.minItems = minimum;
  if (typeof maximum === "number")
    json.maxItems = maximum;
  json.type = "array";
  json.items = processSchema(def.element, ctx, {
    ...params,
    path: [...params.path, "items"]
  });
};
function inputOptin(schema) {
  const def = schema._zod.def;
  if (def.type === "pipe" && def.in._zod.traits.has("$ZodTransform")) {
    return inputOptin(def.out);
  }
  if (def.type === "catch") {
    return inputOptin(def.innerType);
  }
  return schema._zod.optin;
}
var objectProcessor = (schema, ctx, _json, params) => {
  const json = _json;
  const def = schema._zod.def;
  const shape = def.shape;
  const symbolKeys = Object.getOwnPropertySymbols(shape);
  if (symbolKeys.length && handleUnrepresentable(schema, ctx, json, params, "Symbol keys cannot be represented in JSON Schema")) {
    return;
  }
  json.type = "object";
  json.properties = {};
  for (const key in shape) {
    assignProp(json.properties, key, processSchema(shape[key], ctx, {
      ...params,
      path: [...params.path, "properties", key]
    }));
  }
  const requiredKeys = [];
  for (const key of Object.keys(shape)) {
    const field = def.shape[key];
    if (ctx.io === "input" ? inputOptin(field) === undefined : field._zod.optout === undefined) {
      requiredKeys.push(key);
    }
  }
  if (requiredKeys.length > 0) {
    json.required = requiredKeys;
  }
  if (def.catchall?._zod.def.type === "never") {
    json.additionalProperties = false;
  } else if (!def.catchall) {
    if (ctx.io === "output")
      json.additionalProperties = false;
  } else if (def.catchall) {
    json.additionalProperties = processSchema(def.catchall, ctx, {
      ...params,
      path: [...params.path, "additionalProperties"]
    });
  }
};
var unionProcessor = (schema, ctx, json, params) => {
  const def = schema._zod.def;
  const isExclusive = def.inclusive === false;
  const options = def.options.map((x, i) => processSchema(x, ctx, {
    ...params,
    path: [...params.path, isExclusive ? "oneOf" : "anyOf", i]
  }));
  if (isExclusive) {
    json.oneOf = options;
  } else {
    json.anyOf = options;
  }
};
var intersectionProcessor = (schema, ctx, json, params) => {
  const def = schema._zod.def;
  const a = processSchema(def.left, ctx, {
    ...params,
    path: [...params.path, "allOf", 0]
  });
  const b = processSchema(def.right, ctx, {
    ...params,
    path: [...params.path, "allOf", 1]
  });
  const isSimpleIntersection = (val) => ("allOf" in val) && Object.keys(val).length === 1;
  const allOf = [
    ...isSimpleIntersection(a) ? a.allOf : [a],
    ...isSimpleIntersection(b) ? b.allOf : [b]
  ];
  json.allOf = allOf;
  ctx.intersections.push(allOf);
};
var pendingRecords = new WeakMap;
var nullableProcessor = (schema, ctx, json, params) => {
  const def = schema._zod.def;
  const inner = processSchema(def.innerType, ctx, params);
  const seen = ctx.seen.get(schema);
  if (ctx.target === "openapi-3.0") {
    seen.ref = def.innerType;
    json.nullable = true;
  } else {
    json.anyOf = [inner, { type: "null" }];
  }
};
var nonoptionalProcessor = (schema, ctx, _json, params) => {
  const def = schema._zod.def;
  processSchema(def.innerType, ctx, params);
  const seen = ctx.seen.get(schema);
  seen.ref = def.innerType;
};
var UNREPRESENTABLE_DEFAULT = Symbol();
function serializeDefaultValue(value, schema, ctx, json, params) {
  let unrepresentable = false;
  const serialized = JSON.stringify(value, (_, val) => {
    if (typeof val !== "bigint")
      return val;
    unrepresentable = true;
    return null;
  });
  if (!unrepresentable)
    return JSON.parse(serialized);
  handleUnrepresentable(schema, ctx, json, params, "BigInt defaults cannot be represented in JSON Schema");
  return UNREPRESENTABLE_DEFAULT;
}
var defaultProcessor = (schema, ctx, json, params) => {
  const def = schema._zod.def;
  processSchema(def.innerType, ctx, params);
  const seen = ctx.seen.get(schema);
  seen.ref = def.innerType;
  const value = serializeDefaultValue(def.defaultValue, schema, ctx, json, params);
  if (value !== UNREPRESENTABLE_DEFAULT)
    json.default = value;
};
var prefaultProcessor = (schema, ctx, json, params) => {
  const def = schema._zod.def;
  processSchema(def.innerType, ctx, params);
  const seen = ctx.seen.get(schema);
  seen.ref = def.innerType;
  if (ctx.io !== "input")
    return;
  const value = serializeDefaultValue(def.defaultValue, schema, ctx, json, params);
  if (value !== UNREPRESENTABLE_DEFAULT)
    json._prefault = value;
};
var catchProcessor = (schema, ctx, json, params) => {
  const def = schema._zod.def;
  processSchema(def.innerType, ctx, params);
  const seen = ctx.seen.get(schema);
  seen.ref = def.innerType;
  let catchValue;
  try {
    catchValue = def.catchValue(undefined);
  } catch {
    handleUnrepresentable(schema, ctx, json, params, "Dynamic catch values are not supported in JSON Schema");
    return;
  }
  json.default = catchValue;
};
var pipeProcessor = (schema, ctx, _json, params) => {
  const def = schema._zod.def;
  const inIsTransform = def.in._zod.traits.has("$ZodTransform");
  const innerType = ctx.io === "input" ? inIsTransform ? def.out : def.in : def.out;
  processSchema(innerType, ctx, params);
  const seen = ctx.seen.get(schema);
  seen.ref = innerType;
};
var readonlyProcessor = (schema, ctx, json, params) => {
  const def = schema._zod.def;
  processSchema(def.innerType, ctx, params);
  const seen = ctx.seen.get(schema);
  seen.ref = def.innerType;
  json.readOnly = true;
};
var optionalProcessor = (schema, ctx, _json, params) => {
  const def = schema._zod.def;
  processSchema(def.innerType, ctx, params);
  const seen = ctx.seen.get(schema);
  seen.ref = def.innerType;
};
// node_modules/zod/v4/classic/errors.js
var _installedErrorProtos = /* @__PURE__ */ new WeakSet([Object.prototype, Error.prototype]);
function _lazyMethod(proto, key, make) {
  Object.defineProperty(proto, key, {
    configurable: true,
    enumerable: false,
    get() {
      const value = make(this);
      Object.defineProperty(this, key, { value, configurable: true, writable: true });
      return value;
    },
    set(value) {
      Object.defineProperty(this, key, { value, configurable: true, writable: true });
    }
  });
}
var initializer2 = (inst, issues) => {
  $ZodError.init(inst, issues);
  inst.name = "ZodError";
  const proto = Object.getPrototypeOf(inst);
  if (_installedErrorProtos.has(proto))
    return;
  _installedErrorProtos.add(proto);
  _lazyMethod(proto, "format", (self) => (mapper) => formatError(self, mapper));
  _lazyMethod(proto, "flatten", (self) => (mapper) => flattenError(self, mapper));
  _lazyMethod(proto, "addIssue", (self) => (issue) => {
    self.issues.push(issue);
    self.message = JSON.stringify(self.issues, jsonStringifyReplacer, 2);
  });
  _lazyMethod(proto, "addIssues", (self) => (issues) => {
    self.issues.push(...issues);
    self.message = JSON.stringify(self.issues, jsonStringifyReplacer, 2);
  });
  Object.defineProperty(proto, "isEmpty", {
    configurable: true,
    enumerable: false,
    get() {
      return this.issues.length === 0;
    }
  });
};
var ZodRealError = /* @__PURE__ */ $constructor("ZodError", initializer2, undefined, {
  Parent: Error
});

// node_modules/zod/v4/classic/parse.js
var parse2 = /* @__PURE__ */ _parse(ZodRealError);
var parseAsync = /* @__PURE__ */ _parseAsync(ZodRealError);
var safeParse = /* @__PURE__ */ _safeParse(ZodRealError);
var safeParseAsync = /* @__PURE__ */ _safeParseAsync(ZodRealError);
var encode = /* @__PURE__ */ _encode(ZodRealError);
var decode = /* @__PURE__ */ _decode(ZodRealError);
var encodeAsync = /* @__PURE__ */ _encodeAsync(ZodRealError);
var decodeAsync = /* @__PURE__ */ _decodeAsync(ZodRealError);
var safeEncode = /* @__PURE__ */ _safeEncode(ZodRealError);
var safeDecode = /* @__PURE__ */ _safeDecode(ZodRealError);
var safeEncodeAsync = /* @__PURE__ */ _safeEncodeAsync(ZodRealError);
var safeDecodeAsync = /* @__PURE__ */ _safeDecodeAsync(ZodRealError);

// node_modules/zod/v4/classic/schemas.js
function _ensureDefaultLocale() {
  if (!globalConfig.localeError)
    config(en_default());
}
function _ensureDefaultMemoizer() {
  if (!globalConfig.memoizer)
    config({ memoizer: memoizer() });
}
var ZodType = /* @__PURE__ */ $constructor("ZodType", (inst, def) => {
  _ensureDefaultLocale();
  $ZodType.init(inst, def);
  inst.def = def;
  inst.type = def.type;
  return inst;
}, {
  check(...chks) {
    const def = this.def;
    return this.clone(mergeDefs(def, {
      checks: [
        ...def.checks ?? [],
        ...chks.map((ch) => typeof ch === "function" ? { _zod: { check: ch, def: { check: "custom" }, onattach: [] } } : ch)
      ]
    }), { parent: true });
  },
  with(...chks) {
    return this.check(...chks);
  },
  clone(def, params) {
    return clone(this, def, params);
  },
  brand() {
    return this;
  },
  register(reg, meta) {
    reg.add(this, meta);
    return this;
  },
  refine(check, params) {
    return this.check(refine(check, params));
  },
  superRefine(refinement, params) {
    return this.check(superRefine(refinement, params));
  },
  overwrite(fn) {
    return this.check(_overwrite(fn));
  },
  optional() {
    return optional(this);
  },
  exactOptional() {
    return exactOptional(this);
  },
  nullable() {
    return nullable(this);
  },
  nullish() {
    return optional(nullable(this));
  },
  nonoptional(params) {
    return nonoptional(this, params);
  },
  array() {
    return array(this);
  },
  or(arg) {
    return union([this, arg]);
  },
  and(arg) {
    return intersection(this, arg);
  },
  transform(tx) {
    return pipe(this, transform(tx));
  },
  default(d) {
    return _default(this, d);
  },
  prefault(d) {
    return prefault(this, d);
  },
  catch(params) {
    return _catch(this, params);
  },
  pipe(target) {
    return pipe(this, target);
  },
  readonly() {
    return readonly(this);
  },
  describe(description) {
    const cl = this.clone();
    globalRegistry.add(cl, { description });
    return cl;
  },
  meta(...args) {
    if (args.length === 0)
      return globalRegistry.get(this);
    const cl = this.clone();
    globalRegistry.add(cl, args[0]);
    return cl;
  },
  isOptional() {
    return this.safeParse(undefined).success;
  },
  isNullable() {
    return this.safeParse(null).success;
  },
  apply(fn, ...args) {
    return args.length === 0 ? fn(this) : fn(this, ...args);
  },
  get "~standard"() {
    return hide(this, "~standard", {
      ...standardProps(this),
      jsonSchema: {
        input: createStandardJSONSchemaMethod(this, "input"),
        output: createStandardJSONSchemaMethod(this, "output")
      }
    });
  },
  set "~standard"(value) {
    own(this, "~standard", value);
  },
  parse: function _parse(data, params) {
    return parse2(this, data, params, { callee: _parse });
  },
  parseAsync: async function _parseAsync(data, params) {
    return await parseAsync(this, data, params, { callee: _parseAsync });
  },
  safeParse(data, params) {
    return safeParse(this, data, params);
  },
  async safeParseAsync(data, params) {
    return safeParseAsync(this, data, params);
  },
  get spa() {
    return this?.safeParseAsync;
  },
  set spa(value) {
    own(this, "spa", value);
  },
  validate(data, params) {
    return validate(this, data, params);
  },
  validateAsync(data, params) {
    return validateAsync(this, data, params);
  },
  encode: function _encode(data, params) {
    return encode(this, data, params, { callee: _encode });
  },
  decode: function _decode(data, params) {
    return decode(this, data, params, { callee: _decode });
  },
  encodeAsync: async function _encodeAsync(data, params) {
    return await encodeAsync(this, data, params, { callee: _encodeAsync });
  },
  decodeAsync: async function _decodeAsync(data, params) {
    return await decodeAsync(this, data, params, { callee: _decodeAsync });
  },
  safeEncode(data, params) {
    return safeEncode(this, data, params);
  },
  safeDecode(data, params) {
    return safeDecode(this, data, params);
  },
  async safeEncodeAsync(data, params) {
    return safeEncodeAsync(this, data, params);
  },
  async safeDecodeAsync(data, params) {
    return safeDecodeAsync(this, data, params);
  },
  toJSONSchema(params) {
    return createToJSONSchemaMethod(this, {})(params);
  },
  get description() {
    return globalRegistry.get(this)?.description;
  },
  get _def() {
    return this._zod.def;
  }
});
var _ZodString = /* @__PURE__ */ $constructor("_ZodString", (inst, def) => {
  $ZodString.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => stringProcessor(inst, ctx, json, params);
}, /* @__PURE__ */ derived({
  format: (inst) => aggregateChecks(inst).format ?? null,
  minLength: (inst) => aggregateChecks(inst).minimum ?? null,
  maxLength: (inst) => aggregateChecks(inst).maximum ?? null
}, {
  regex(...args) {
    return this.check(_regex(...args));
  },
  includes(...args) {
    return this.check(_includes(...args));
  },
  startsWith(...args) {
    return this.check(_startsWith(...args));
  },
  endsWith(...args) {
    return this.check(_endsWith(...args));
  },
  min(...args) {
    return this.check(_minLength(...args));
  },
  max(...args) {
    return this.check(_maxLength(...args));
  },
  length(...args) {
    return this.check(_length(...args));
  },
  nonempty(...args) {
    return this.check(_minLength(1, ...args));
  },
  lowercase(params) {
    return this.check(_lowercase(params));
  },
  uppercase(params) {
    return this.check(_uppercase(params));
  },
  trim() {
    return this.check(_trim());
  },
  normalize(...args) {
    return this.check(_normalize(...args));
  },
  toLowerCase() {
    return this.check(_toLowerCase());
  },
  toUpperCase() {
    return this.check(_toUpperCase());
  },
  slugify() {
    return this.check(_slugify());
  }
}));
var ZodString = /* @__PURE__ */ $constructor("ZodString", (inst, def) => {
  $ZodString.init(inst, def);
  _ZodString.init(inst, def);
}, {
  email(params) {
    return this.check(_email(ZodEmail, params));
  },
  url(params) {
    return this.check(_url(ZodURL, params));
  },
  jwt(params) {
    return this.check(_jwt(ZodJWT, params));
  },
  emoji(params) {
    return this.check(_emoji2(ZodEmoji, params));
  },
  guid(params) {
    return this.check(_guid(ZodGUID, params));
  },
  uuid(params) {
    return this.check(_uuid(ZodUUID, params));
  },
  uuidv4(params) {
    return this.check(_uuidv4(ZodUUID, params));
  },
  uuidv6(params) {
    return this.check(_uuidv6(ZodUUID, params));
  },
  uuidv7(params) {
    return this.check(_uuidv7(ZodUUID, params));
  },
  nanoid(params) {
    return this.check(_nanoid(ZodNanoID, params));
  },
  cuid(params) {
    return this.check(_cuid(ZodCUID, params));
  },
  cuid2(params) {
    return this.check(_cuid2(ZodCUID2, params));
  },
  ulid(params) {
    return this.check(_ulid(ZodULID, params));
  },
  base64(params) {
    return this.check(_base64(ZodBase64, params));
  },
  base64url(params) {
    return this.check(_base64url(ZodBase64URL, params));
  },
  xid(params) {
    return this.check(_xid(ZodXID, params));
  },
  ksuid(params) {
    return this.check(_ksuid(ZodKSUID, params));
  },
  ipv4(params) {
    return this.check(_ipv4(ZodIPv4, params));
  },
  ipv6(params) {
    return this.check(_ipv6(ZodIPv6, params));
  },
  cidrv4(params) {
    return this.check(_cidrv4(ZodCIDRv4, params));
  },
  cidrv6(params) {
    return this.check(_cidrv6(ZodCIDRv6, params));
  },
  e164(params) {
    return this.check(_e164(ZodE164, params));
  },
  datetime(params) {
    return this.check(_isoDateTime(ZodISODateTime, params));
  },
  date(params) {
    return this.check(_isoDate(ZodISODate, params));
  },
  time(params) {
    return this.check(_isoTime(ZodISOTime, params));
  },
  duration(params) {
    return this.check(_isoDuration(ZodISODuration, params));
  }
});
function string2(params) {
  return _string(ZodString, params);
}
var ZodStringFormat = /* @__PURE__ */ $constructor("ZodStringFormat", (inst, def) => {
  $ZodStringFormat.init(inst, def);
  _ZodString.init(inst, def);
});
var ZodISODateTime = /* @__PURE__ */ $constructor("ZodISODateTime", (inst, def) => {
  $ZodISODateTime.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodISODate = /* @__PURE__ */ $constructor("ZodISODate", (inst, def) => {
  $ZodISODate.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodISOTime = /* @__PURE__ */ $constructor("ZodISOTime", (inst, def) => {
  $ZodISOTime.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodISODuration = /* @__PURE__ */ $constructor("ZodISODuration", (inst, def) => {
  $ZodISODuration.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodEmail = /* @__PURE__ */ $constructor("ZodEmail", (inst, def) => {
  $ZodEmail.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodGUID = /* @__PURE__ */ $constructor("ZodGUID", (inst, def) => {
  $ZodGUID.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodUUID = /* @__PURE__ */ $constructor("ZodUUID", (inst, def) => {
  $ZodUUID.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodURL = /* @__PURE__ */ $constructor("ZodURL", (inst, def) => {
  $ZodURL.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodEmoji = /* @__PURE__ */ $constructor("ZodEmoji", (inst, def) => {
  $ZodEmoji.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodNanoID = /* @__PURE__ */ $constructor("ZodNanoID", (inst, def) => {
  $ZodNanoID.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodCUID = /* @__PURE__ */ $constructor("ZodCUID", (inst, def) => {
  $ZodCUID.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodCUID2 = /* @__PURE__ */ $constructor("ZodCUID2", (inst, def) => {
  $ZodCUID2.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodULID = /* @__PURE__ */ $constructor("ZodULID", (inst, def) => {
  $ZodULID.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodXID = /* @__PURE__ */ $constructor("ZodXID", (inst, def) => {
  $ZodXID.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodKSUID = /* @__PURE__ */ $constructor("ZodKSUID", (inst, def) => {
  $ZodKSUID.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodIPv4 = /* @__PURE__ */ $constructor("ZodIPv4", (inst, def) => {
  $ZodIPv4.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodIPv6 = /* @__PURE__ */ $constructor("ZodIPv6", (inst, def) => {
  $ZodIPv6.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodCIDRv4 = /* @__PURE__ */ $constructor("ZodCIDRv4", (inst, def) => {
  $ZodCIDRv4.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodCIDRv6 = /* @__PURE__ */ $constructor("ZodCIDRv6", (inst, def) => {
  $ZodCIDRv6.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodBase64 = /* @__PURE__ */ $constructor("ZodBase64", (inst, def) => {
  $ZodBase64.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodBase64URL = /* @__PURE__ */ $constructor("ZodBase64URL", (inst, def) => {
  $ZodBase64URL.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodE164 = /* @__PURE__ */ $constructor("ZodE164", (inst, def) => {
  $ZodE164.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodJWT = /* @__PURE__ */ $constructor("ZodJWT", (inst, def) => {
  $ZodJWT.init(inst, def);
  ZodStringFormat.init(inst, def);
});
var ZodNumber = /* @__PURE__ */ $constructor("ZodNumber", (inst, def) => {
  $ZodNumber.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => numberProcessor(inst, ctx, json, params);
  inst.isFinite = true;
}, /* @__PURE__ */ derived({
  minValue: (inst) => {
    const { minimum, exclusiveMinimum } = aggregateChecks(inst);
    return Math.max(minimum ?? Number.NEGATIVE_INFINITY, exclusiveMinimum ?? Number.NEGATIVE_INFINITY);
  },
  maxValue: (inst) => {
    const { maximum, exclusiveMaximum } = aggregateChecks(inst);
    return Math.min(maximum ?? Number.POSITIVE_INFINITY, exclusiveMaximum ?? Number.POSITIVE_INFINITY);
  },
  isInt: (inst) => {
    const { isInt, multipleOf } = aggregateChecks(inst);
    return !!isInt || !!multipleOf?.some(Number.isSafeInteger);
  },
  format: (inst) => aggregateChecks(inst).format ?? null
}, {
  gt(value, params) {
    return this.check(_gt(value, params));
  },
  gte(value, params) {
    return this.check(_gte(value, params));
  },
  min(value, params) {
    return this.check(_gte(value, params));
  },
  lt(value, params) {
    return this.check(_lt(value, params));
  },
  lte(value, params) {
    return this.check(_lte(value, params));
  },
  max(value, params) {
    return this.check(_lte(value, params));
  },
  int(params) {
    return this.check(int(params));
  },
  safe(params) {
    return this.check(int(params));
  },
  positive(params) {
    return this.check(_gt(0, params));
  },
  nonnegative(params) {
    return this.check(_gte(0, params));
  },
  negative(params) {
    return this.check(_lt(0, params));
  },
  nonpositive(params) {
    return this.check(_lte(0, params));
  },
  multipleOf(value, params) {
    return this.check(_multipleOf(value, params));
  },
  step(value, params) {
    return this.check(_multipleOf(value, params));
  },
  finite() {
    return this;
  }
}));
function number2(params) {
  return _number(ZodNumber, params);
}
var ZodNumberFormat = /* @__PURE__ */ $constructor("ZodNumberFormat", (inst, def) => {
  $ZodNumberFormat.init(inst, def);
  ZodNumber.init(inst, def);
});
function int(params) {
  return _int(ZodNumberFormat, params);
}
var ZodBoolean = /* @__PURE__ */ $constructor("ZodBoolean", (inst, def) => {
  $ZodBoolean.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => booleanProcessor(inst, ctx, json, params);
});
function boolean2(params) {
  return _boolean(ZodBoolean, params);
}
var ZodUnknown = /* @__PURE__ */ $constructor("ZodUnknown", (inst, def) => {
  $ZodUnknown.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => unknownProcessor(inst, ctx, json, params);
});
function unknown() {
  return _unknown(ZodUnknown);
}
var ZodNever = /* @__PURE__ */ $constructor("ZodNever", (inst, def) => {
  $ZodNever.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => neverProcessor(inst, ctx, json, params);
});
function never(params) {
  return _never(ZodNever, params);
}
var ZodArray = /* @__PURE__ */ $constructor("ZodArray", (inst, def) => {
  _ensureDefaultMemoizer();
  $ZodArray.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => arrayProcessor(inst, ctx, json, params);
  inst.element = def.element;
}, {
  min(n, params) {
    return this.check(_minLength(n, params));
  },
  nonempty(params) {
    return this.check(_minLength(1, params));
  },
  max(n, params) {
    return this.check(_maxLength(n, params));
  },
  length(n, params) {
    return this.check(_length(n, params));
  },
  unwrap() {
    return this.element;
  }
});
function array(element, params) {
  return _array(ZodArray, element, params);
}
var ZodObject = /* @__PURE__ */ $constructor("ZodObject", (inst, def) => {
  _ensureDefaultMemoizer();
  $ZodObjectJIT.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => objectProcessor(inst, ctx, json, params);
  installLazyProp(inst, "shape", (self) => self._zod.def.shape, false);
}, {
  keyof() {
    return _enum(Object.keys(this._zod.def.shape));
  },
  catchall(catchall) {
    return this.clone(mergeDefs(this._zod.def, { catchall }));
  },
  passthrough() {
    return this.clone(mergeDefs(this._zod.def, { catchall: unknown() }));
  },
  loose() {
    return this.clone(mergeDefs(this._zod.def, { catchall: unknown() }));
  },
  strict() {
    return this.clone(mergeDefs(this._zod.def, { catchall: never() }));
  },
  strip() {
    return this.clone(mergeDefs(this._zod.def, { catchall: undefined }));
  },
  extend(incoming) {
    return extend(this, incoming);
  },
  safeExtend(incoming) {
    return safeExtend(this, incoming);
  },
  merge(other) {
    return merge(this, other);
  },
  pick(mask) {
    return pick(this, mask);
  },
  omit(mask) {
    return omit(this, mask);
  },
  partial(...args) {
    return partial(ZodOptional, this, args[0]);
  },
  exactPartial(...args) {
    return partial(ZodExactOptional, this, args[0], "exactPartial");
  },
  required(...args) {
    return required(ZodNonOptional, this, args[0]);
  }
});
function object(shape, params) {
  const def = {
    type: "object",
    shape: shape ?? {},
    ...normalizeParams(params)
  };
  return new ZodObject(def);
}
var ZodUnion = /* @__PURE__ */ $constructor("ZodUnion", (inst, def) => {
  $ZodUnion.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => unionProcessor(inst, ctx, json, params);
  inst.options = def.options;
});
function union(options, params) {
  return new ZodUnion({
    type: "union",
    options,
    ...normalizeParams(params)
  });
}
var ZodDiscriminatedUnion = /* @__PURE__ */ $constructor("ZodDiscriminatedUnion", (inst, def) => {
  ZodUnion.init(inst, def);
  $ZodDiscriminatedUnion.init(inst, def);
});
function discriminatedUnion(discriminator, options, params) {
  return new ZodDiscriminatedUnion({
    type: "union",
    options,
    discriminator,
    ...normalizeParams(params)
  });
}
var ZodIntersection = /* @__PURE__ */ $constructor("ZodIntersection", (inst, def) => {
  $ZodIntersection.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => intersectionProcessor(inst, ctx, json, params);
});
function intersection(left, right) {
  return new ZodIntersection({
    type: "intersection",
    left,
    right
  });
}
var ZodEnum = /* @__PURE__ */ $constructor("ZodEnum", (inst, def) => {
  $ZodEnum.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => enumProcessor(inst, ctx, json, params);
  inst.enum = def.entries;
  inst.options = [...inst._zod.values];
  const keys = new Set(Object.keys(def.entries));
  inst.extract = (values, params) => {
    const newEntries = {};
    for (const value of values) {
      if (keys.has(value)) {
        newEntries[value] = def.entries[value];
      } else
        throw new Error(`Key ${value} not found in enum`);
    }
    return new ZodEnum({
      ...def,
      checks: [],
      ...normalizeParams(params),
      entries: newEntries
    });
  };
  inst.exclude = (values, params) => {
    const newEntries = { ...def.entries };
    for (const value of values) {
      if (keys.has(value)) {
        delete newEntries[value];
      } else
        throw new Error(`Key ${value} not found in enum`);
    }
    return new ZodEnum({
      ...def,
      checks: [],
      ...normalizeParams(params),
      entries: newEntries
    });
  };
});
function _enum(values, params) {
  const entries = Array.isArray(values) ? Object.fromEntries(values.map((v) => [v, v])) : values;
  return new ZodEnum({
    type: "enum",
    entries,
    ...normalizeParams(params)
  });
}
var ZodLiteral = /* @__PURE__ */ $constructor("ZodLiteral", (inst, def) => {
  $ZodLiteral.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => literalProcessor(inst, ctx, json, params);
  inst.values = new Set(def.values);
  Object.defineProperty(inst, "value", {
    get() {
      if (def.values.length > 1) {
        throw new Error("This schema contains multiple valid literal values. Use `.values` instead.");
      }
      return def.values[0];
    }
  });
});
function literal(value, params) {
  return new ZodLiteral({
    type: "literal",
    values: Array.isArray(value) ? value : [value],
    ...normalizeParams(params)
  });
}
var ZodTransform = /* @__PURE__ */ $constructor("ZodTransform", (inst, def) => {
  _ensureDefaultMemoizer();
  $ZodTransform.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => transformProcessor(inst, ctx, json, params);
  inst._zod.parse = (payload, _ctx) => {
    if (_ctx.direction === "backward") {
      throw new $ZodEncodeError(inst.constructor.name);
    }
    payload.addIssue = (issue2) => {
      if (typeof issue2 === "string") {
        payload.issues.push(issue(issue2, payload.value, def));
      } else {
        const _issue = issue2;
        if (_issue.fatal)
          _issue.continue = false;
        _issue.code ?? (_issue.code = "custom");
        if (!("input" in _issue))
          _issue.input = payload.value;
        _issue.inst ?? (_issue.inst = inst);
        payload.issues.push(issue(_issue));
      }
    };
    const output = def.transform(payload.value, payload);
    if (output instanceof Promise) {
      return output.then((output) => {
        payload.value = output;
        return payload;
      });
    }
    payload.value = output;
    return payload;
  };
});
function transform(fn) {
  return new ZodTransform({
    type: "transform",
    transform: fn
  });
}
var ZodOptional = /* @__PURE__ */ $constructor("ZodOptional", (inst, def) => {
  $ZodOptional.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => optionalProcessor(inst, ctx, json, params);
  inst.unwrap = () => inst._zod.def.innerType;
});
function optional(innerType) {
  return new ZodOptional({
    type: "optional",
    innerType
  });
}
var ZodExactOptional = /* @__PURE__ */ $constructor("ZodExactOptional", (inst, def) => {
  $ZodExactOptional.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => optionalProcessor(inst, ctx, json, params);
  inst.unwrap = () => inst._zod.def.innerType;
});
function exactOptional(innerType) {
  return new ZodExactOptional({
    type: "optional",
    innerType
  });
}
var ZodNullable = /* @__PURE__ */ $constructor("ZodNullable", (inst, def) => {
  $ZodNullable.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => nullableProcessor(inst, ctx, json, params);
  inst.unwrap = () => inst._zod.def.innerType;
});
function nullable(innerType) {
  return new ZodNullable({
    type: "nullable",
    innerType
  });
}
var ZodDefault = /* @__PURE__ */ $constructor("ZodDefault", (inst, def) => {
  $ZodDefault.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => defaultProcessor(inst, ctx, json, params);
  inst.unwrap = () => inst._zod.def.innerType;
  inst.removeDefault = inst.unwrap;
});
function _default(innerType, defaultValue) {
  return new ZodDefault({
    type: "default",
    innerType,
    get defaultValue() {
      return typeof defaultValue === "function" ? defaultValue() : shallowClone(defaultValue);
    }
  });
}
var ZodPrefault = /* @__PURE__ */ $constructor("ZodPrefault", (inst, def) => {
  $ZodPrefault.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => prefaultProcessor(inst, ctx, json, params);
  inst.unwrap = () => inst._zod.def.innerType;
});
function prefault(innerType, defaultValue) {
  return new ZodPrefault({
    type: "prefault",
    innerType,
    get defaultValue() {
      return typeof defaultValue === "function" ? defaultValue() : shallowClone(defaultValue);
    }
  });
}
var ZodNonOptional = /* @__PURE__ */ $constructor("ZodNonOptional", (inst, def) => {
  $ZodNonOptional.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => nonoptionalProcessor(inst, ctx, json, params);
  inst.unwrap = () => inst._zod.def.innerType;
});
function nonoptional(innerType, params) {
  return new ZodNonOptional({
    type: "nonoptional",
    innerType,
    ...normalizeParams(params)
  });
}
var ZodCatch = /* @__PURE__ */ $constructor("ZodCatch", (inst, def) => {
  $ZodCatch.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => catchProcessor(inst, ctx, json, params);
  inst.unwrap = () => inst._zod.def.innerType;
  inst.removeCatch = inst.unwrap;
});
function _catch(innerType, catchValue) {
  return new ZodCatch({
    type: "catch",
    innerType,
    catchValue: typeof catchValue === "function" ? catchValue : constantCatch(catchValue)
  });
}
var ZodPipe = /* @__PURE__ */ $constructor("ZodPipe", (inst, def) => {
  $ZodPipe.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => pipeProcessor(inst, ctx, json, params);
  inst.in = def.in;
  inst.out = def.out;
});
function pipe(in_, out) {
  return new ZodPipe({
    type: "pipe",
    in: in_,
    out
  });
}
var ZodReadonly = /* @__PURE__ */ $constructor("ZodReadonly", (inst, def) => {
  $ZodReadonly.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => readonlyProcessor(inst, ctx, json, params);
  inst.unwrap = () => inst._zod.def.innerType;
});
function readonly(innerType) {
  return new ZodReadonly({
    type: "readonly",
    innerType
  });
}
var ZodCustom = /* @__PURE__ */ $constructor("ZodCustom", (inst, def) => {
  $ZodCustom.init(inst, def);
  ZodType.init(inst, def);
  inst._zod.processJSONSchema = (ctx, json, params) => customProcessor(inst, ctx, json, params);
});
function refine(fn, _params = {}) {
  return _refine(ZodCustom, fn, _params);
}
function superRefine(fn, params) {
  return _superRefine(fn, params);
}

// node_modules/zod/v4/classic/compat.js
var ZodIssueCode = {
  invalid_type: "invalid_type",
  too_big: "too_big",
  too_small: "too_small",
  invalid_format: "invalid_format",
  not_multiple_of: "not_multiple_of",
  unrecognized_keys: "unrecognized_keys",
  invalid_union: "invalid_union",
  invalid_key: "invalid_key",
  invalid_element: "invalid_element",
  invalid_value: "invalid_value",
  custom: "custom"
};
var ZodFirstPartyTypeKind;
(function(ZodFirstPartyTypeKind) {})(ZodFirstPartyTypeKind || (ZodFirstPartyTypeKind = {}));
// packages/shared/src/codeSecurityTypes.ts
var COVERAGE_REASONS = [
  "none",
  "too_many_commits",
  "lockfile_too_large",
  "too_many_lockfiles",
  "too_many_findings",
  "output_too_large",
  "tool_timeout",
  "parse_error",
  "fetch_failed",
  "upstream_error",
  "osv_unreachable",
  "scan_job_failed",
  "base_unavailable"
];
var DEFAULT_POLICY = Object.freeze({ mode: "block", secretsBlock: true, vulnBlockSeverity: "high" });

// packages/github/src/scan/report.ts
var REPORT_VERSION = 1;
var LIMITS = {
  maxCommits: 250,
  maxLockfileBytes: 20 * 1024 * 1024,
  maxLockfiles: 200,
  maxFindingsPerTool: 500,
  maxBodyBytes: 2 * 1024 * 1024,
  maxPathBytes: 1024,
  maxInventory: 20000,
  maxChunkChars: 90000,
  maxChunks: 4,
  maxDecompressedBytes: 4 * 1024 * 1024
};
var bytesAtMost = (n) => (s) => Buffer.byteLength(s, "utf8") <= n;
var Sha = string2().regex(/^[0-9a-f]{40}$/);
var Digest = string2().regex(/^[0-9a-f]{64}$/);
var RepoPath = string2().min(1).refine(bytesAtMost(LIMITS.maxPathBytes), { message: `path is longer than ${LIMITS.maxPathBytes} bytes` }).refine((p) => !p.startsWith("/") && !p.split("/").some((seg) => seg === "" || seg === "..") && !/[\x00-\x1f\x7f]/.test(p), { message: 'path must be relative, without empty or ".." segments or control characters' });
var AdvisoryId = string2().regex(/^(GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|CVE-\d{4}-\d{4,}|[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9.-]{1,64})$/);
var Ecosystem = string2().regex(/^[A-Za-z][A-Za-z0-9.+ -]{0,39}$/);
var PackageName = string2().min(1).max(214).regex(/^[^\s\x00-\x1f\x7f]+$/);
var Version = string2().min(1).max(128).regex(/^[^\s\x00-\x1f\x7f]+$/);
var ToolVersion = string2().regex(/^v?\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$/);
var BranchRef = string2().max(256).regex(/^refs\/heads\/[^\s\x00-\x1f\x7f]+$/);
var PrMergeRef = string2().regex(/^refs\/pull\/([1-9]\d{0,9})\/merge$/);
var RuleId = string2().regex(/^[a-z0-9][a-z0-9-]{0,63}$/);
var CoverageZ = _enum(["complete", "incomplete_input", "failed"]);
var CoverageReasonZ = _enum(COVERAGE_REASONS);
var EVIDENCE_LIMITS = {
  maxValueBytes: 1024,
  maxLines: 8,
  maxLineBytes: 200,
  maxEvidenceBytes: 3072,
  maxVia: 3,
  maxViaBytes: 300
};
var CONTROL_EXCEPT_TAB_LF = /[\x00-\x08\x0b-\x1f\x7f]/;
var CONTROL_EXCEPT_TAB = /[\x00-\x08\x0a-\x1f\x7f]/;
var EvidenceLine = object({
  n: number2().int().positive(),
  text: string2().refine(bytesAtMost(EVIDENCE_LIMITS.maxLineBytes), { message: "evidence line is too long" }).refine((s) => !CONTROL_EXCEPT_TAB.test(s), { message: "evidence line has a control character" })
}).strict();
var SecretEvidenceZ = object({
  value: string2().min(1).refine(bytesAtMost(EVIDENCE_LIMITS.maxValueBytes), { message: "evidence value is too long" }).refine((s) => !CONTROL_EXCEPT_TAB_LF.test(s), { message: "evidence value has a control character" }),
  valueTruncated: boolean2(),
  lines: array(EvidenceLine).min(1).max(EVIDENCE_LIMITS.maxLines).optional(),
  omitted: _enum(["file_too_large", "binary", "unreadable", "too_large"]).optional()
}).strict().refine((e) => !(e.lines !== undefined && e.omitted !== undefined), { message: "evidence has both lines and omitted" }).refine((e) => Buffer.byteLength(JSON.stringify(e), "utf8") <= EVIDENCE_LIMITS.maxEvidenceBytes, { message: `evidence is larger than ${EVIDENCE_LIMITS.maxEvidenceBytes} bytes` });
var VulnUsageZ = object({
  relation: _enum(["direct", "transitive", "unknown"]),
  scopes: array(_enum(["prod", "dev", "optional", "unknown"])).min(1).max(4),
  via: array(string2().min(1).refine(bytesAtMost(EVIDENCE_LIMITS.maxViaBytes), { message: "via chain is too long" }).refine((s) => !CONTROL_EXCEPT_TAB.test(s), { message: "via chain has a control character" })).max(EVIDENCE_LIMITS.maxVia)
}).strict();
var SecretFinding = object({
  ruleId: RuleId,
  path: RepoPath,
  startLine: number2().int().positive(),
  endLine: number2().int().positive(),
  commitSha: Sha,
  valueDigest: Digest,
  inHeadTree: boolean2(),
  evidence: SecretEvidenceZ.optional()
}).strict().refine((f) => f.endLine >= f.startLine, { message: "endLine is before startLine", path: ["endLine"] });
var VulnFinding = object({
  advisoryIds: array(AdvisoryId).min(1).max(16),
  ecosystem: Ecosystem,
  package: PackageName,
  version: Version,
  manifestPath: RepoPath,
  introduced: boolean2(),
  usage: VulnUsageZ.optional()
}).strict();
var ManifestCoverage = object({
  side: _enum(["head", "base"]),
  path: RepoPath,
  status: _enum(["scanned", "unsupported", "parse_error", "too_large"])
}).strict();
var InventoryRow = object({
  ecosystem: Ecosystem,
  package: PackageName,
  version: Version,
  manifestPath: RepoPath
}).strict();
var ScanOutput = object({
  version: literal(REPORT_VERSION),
  scanResult: literal("success"),
  commits: array(Sha).max(LIMITS.maxCommits),
  secrets: object({
    coverage: CoverageZ,
    reason: CoverageReasonZ,
    tool: object({ name: literal("gitleaks"), version: ToolVersion }).strict(),
    findings: array(SecretFinding).max(LIMITS.maxFindingsPerTool)
  }).strict(),
  vulnerabilities: object({
    coverage: object({ head: CoverageZ, base: _enum(["complete", "incomplete", "none"]) }).strict(),
    reason: object({ head: CoverageReasonZ, base: CoverageReasonZ }).strict(),
    manifests: array(ManifestCoverage).max(2 * LIMITS.maxLockfiles),
    tool: object({ name: literal("osv-scanner"), version: ToolVersion }).strict(),
    queriedAt: string2().datetime(),
    findings: array(VulnFinding).max(LIMITS.maxFindingsPerTool)
  }).strict(),
  inventory: union([array(InventoryRow).max(LIMITS.maxInventory), literal("omitted")]).optional(),
  treeScanned: boolean2()
}).strict().refine((o) => o.secrets.coverage === "complete" === (o.secrets.reason === "none"), { message: "secrets: coverage is complete exactly when the reason is none", path: ["secrets", "reason"] }).refine((o) => o.vulnerabilities.coverage.head === "complete" === (o.vulnerabilities.reason.head === "none"), { message: "vulnerabilities: head coverage is complete exactly when the head reason is none", path: ["vulnerabilities", "reason", "head"] }).refine((o) => o.vulnerabilities.coverage.base === "incomplete" === (o.vulnerabilities.reason.base !== "none"), { message: "vulnerabilities: base coverage is incomplete exactly when the base reason is not none", path: ["vulnerabilities", "reason", "base"] });
var FailureEnvelope = object({
  version: literal(REPORT_VERSION),
  scanResult: _enum(["failure", "cancelled", "timed_out", "skipped"])
}).strict();
var idBase = { headSha: Sha, sha: Sha, runId: number2().int().positive(), runAttempt: number2().int().positive() };
var ReportIdentity = discriminatedUnion("event", [
  object({
    event: literal("pull_request"),
    prNumber: number2().int().positive(),
    ref: PrMergeRef,
    baseRef: string2().min(1).max(256),
    baseSha: Sha,
    ...idBase
  }).strict(),
  object({ event: literal("push"), ref: BranchRef, before: Sha, after: Sha, ...idBase }).strict(),
  object({ event: literal("workflow_dispatch"), ref: BranchRef, ...idBase }).strict()
]).superRefine((i, ctx) => {
  if (i.event === "pull_request" && i.ref !== `refs/pull/${i.prNumber}/merge`) {
    ctx.addIssue({ code: ZodIssueCode.custom, path: ["ref"], message: "ref must be refs/pull/<prNumber>/merge" });
  }
  if (i.event === "push" && !(i.sha === i.after && i.headSha === i.after)) {
    ctx.addIssue({ code: ZodIssueCode.custom, path: ["sha"], message: "a push must have sha = headSha = after" });
  }
  if (i.event === "workflow_dispatch" && i.headSha !== i.sha) {
    ctx.addIssue({ code: ZodIssueCode.custom, path: ["headSha"], message: "a dispatch must have headSha = sha" });
  }
});
var Report = object({ identity: ReportIdentity, scan: union([ScanOutput, FailureEnvelope]) }).strict();
var SealedScan = string2().min(1).max(LIMITS.maxChunkChars * LIMITS.maxChunks).regex(/^[A-Za-z0-9+/]*={0,2}$/);
var WireReport = union([
  object({ identity: ReportIdentity, sealed: SealedScan }).strict(),
  object({ identity: ReportIdentity, scan: FailureEnvelope }).strict()
]);
function encodeScanOutput(json, sealer) {
  const gzipped = import_node_zlib.gzipSync(Buffer.from(json, "utf8"));
  const encoded = (sealer ? sealer(gzipped) : gzipped).toString("base64");
  const chunks = [];
  for (let i = 0;i < encoded.length; i += LIMITS.maxChunkChars) {
    chunks.push(encoded.slice(i, i + LIMITS.maxChunkChars));
  }
  if (chunks.length > LIMITS.maxChunks) {
    throw new RangeError(`scan output needs ${chunks.length} chunks, more than ${LIMITS.maxChunks}`);
  }
  return chunks;
}

// apps/github-scan-action/src/event.ts
var ZERO_SHA = "0".repeat(40);
var CALLER_WORKFLOW_PATH = ".github/workflows/jutsu-security.yml";
var SHA = /^[0-9a-f]{40}$/;
var BRANCH_REF = /^refs\/heads\/[^\s\x00-\x1f\x7f]+$/;
function obj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? v : null;
}
function sha(v) {
  return typeof v === "string" && SHA.test(v) ? v : null;
}
function readTarget(eventName, event, env) {
  const e = obj(event);
  if (e === null)
    return { kind: "unsupported", why: "the event payload could not be read" };
  switch (eventName) {
    case "pull_request": {
      const pr = obj(e.pull_request);
      const head = obj(pr?.head);
      const base = obj(pr?.base);
      const prNumber = pr?.number;
      const headSha = sha(head?.sha);
      const baseSha = sha(base?.sha);
      const baseRef = base?.ref;
      if (e.action === "closed")
        return { kind: "unsupported", why: "the pull request is closed" };
      if (typeof prNumber !== "number" || !Number.isSafeInteger(prNumber) || prNumber < 1 || headSha === null || baseSha === null || typeof baseRef !== "string" || baseRef.length === 0) {
        return { kind: "unsupported", why: "the pull_request event lacks a number, head or base" };
      }
      return { kind: "pull_request", prNumber, headSha, baseSha, baseRef };
    }
    case "push": {
      const ref = env.GITHUB_REF ?? (typeof e.ref === "string" ? e.ref : "");
      const before = sha(e.before);
      const after = sha(e.after);
      if (e.deleted === true || after === null || after === ZERO_SHA) {
        return { kind: "unsupported", why: "the push deleted the branch" };
      }
      if (!BRANCH_REF.test(ref))
        return { kind: "unsupported", why: `the push is to ${ref || "an unknown ref"}, not a branch` };
      if (before === null)
        return { kind: "unsupported", why: "the push event lacks before" };
      return { kind: "push", ref, before, after };
    }
    case "workflow_dispatch": {
      const ref = env.GITHUB_REF ?? "";
      const s = sha(env.GITHUB_SHA);
      if (!BRANCH_REF.test(ref))
        return { kind: "unsupported", why: `the run is on ${ref || "an unknown ref"}, not a branch` };
      if (s === null)
        return { kind: "unsupported", why: "GITHUB_SHA is not a commit SHA" };
      return { kind: "workflow_dispatch", ref, sha: s };
    }
    default:
      return { kind: "unsupported", why: `the ${eventName ?? "unknown"} event is not scanned` };
  }
}
function planScan(t, f) {
  switch (t.kind) {
    case "pull_request":
      return f.mergeBase === null ? { head: t.headSha, base: null, baseUnavailable: true, range: null, rangeUnavailable: true, treeScan: false, inventory: false } : {
        head: t.headSha,
        base: f.mergeBase,
        baseUnavailable: false,
        range: { from: f.mergeBase, to: t.headSha },
        rangeUnavailable: false,
        treeScan: false,
        inventory: false
      };
    case "push":
      if (t.before === ZERO_SHA) {
        return { head: t.after, base: null, baseUnavailable: false, range: null, rangeUnavailable: false, treeScan: true, inventory: true };
      }
      if (!f.beforeAvailable) {
        return { head: t.after, base: null, baseUnavailable: true, range: null, rangeUnavailable: true, treeScan: true, inventory: true };
      }
      return {
        head: t.after,
        base: t.before,
        baseUnavailable: false,
        range: { from: t.before, to: t.after },
        rangeUnavailable: false,
        treeScan: f.workflowTouched,
        inventory: true
      };
    case "workflow_dispatch":
      return { head: t.sha, base: null, baseUnavailable: false, range: null, rangeUnavailable: false, treeScan: true, inventory: true };
  }
}
function buildIdentity(t, env) {
  const runId = Number(env.GITHUB_RUN_ID);
  const runAttempt = Number(env.GITHUB_RUN_ATTEMPT);
  const runSha = env.GITHUB_SHA ?? "";
  let candidate;
  switch (t.kind) {
    case "pull_request":
      candidate = {
        event: "pull_request",
        prNumber: t.prNumber,
        ref: env.GITHUB_REF ?? "",
        sha: runSha,
        headSha: t.headSha,
        baseRef: t.baseRef,
        baseSha: t.baseSha,
        runId,
        runAttempt
      };
      break;
    case "push":
      candidate = { event: "push", ref: t.ref, before: t.before, after: t.after, sha: runSha, headSha: t.after, runId, runAttempt };
      break;
    case "workflow_dispatch":
      candidate = { event: "workflow_dispatch", ref: t.ref, sha: runSha, headSha: t.sha, runId, runAttempt };
      break;
  }
  const parsed = ReportIdentity.safeParse(candidate);
  if (!parsed.success) {
    const fields = [...new Set(parsed.error.issues.map((i) => i.path.join(".") || "(root)"))].join(", ");
    return { ok: false, why: `the run's identity does not validate (${fields})` };
  }
  return { ok: true, identity: parsed.data };
}

// apps/github-scan-action/src/git.ts
var import_node_fs = require("node:fs");
var import_node_path = require("node:path");
var PASSED = [
  "PATH",
  "HOME",
  "LANG",
  "LC_ALL",
  "TMPDIR",
  "TMP",
  "TEMP",
  "RUNNER_TEMP",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy"
];
function childBaseEnv(parent) {
  const env = {};
  for (const k of PASSED) {
    const v = parent[k];
    if (v !== undefined)
      env[k] = v;
  }
  return env;
}
function basicAuthValue(token) {
  return `basic ${Buffer.from(`x-access-token:${token}`, "utf8").toString("base64")}`;
}
function gitEnv(parent, auth) {
  const env = childBaseEnv(parent);
  env.GIT_TERMINAL_PROMPT = "0";
  env.GIT_CONFIG_NOSYSTEM = "1";
  env.GIT_CONFIG_GLOBAL = "/dev/null";
  env.GIT_LITERAL_PATHSPECS = "1";
  env.GIT_OPTIONAL_LOCKS = "0";
  const entries = [];
  if (auth !== null) {
    const server = auth.serverUrl.replace(/\/+$/, "");
    entries.push([`http.${server}/.extraheader`, `AUTHORIZATION: ${basicAuthValue(auth.token)}`]);
  }
  entries.push(["promisor.quiet", "true"], ["gc.auto", "0"], ["maintenance.auto", "false"], ["core.hooksPath", "/dev/null"], ["core.attributesFile", "/dev/null"], ["core.fsmonitor", "false"], ["fetch.recurseSubmodules", "false"], ["protocol.version", "2"]);
  env.GIT_CONFIG_COUNT = String(entries.length);
  entries.forEach(([k, v], i) => {
    env[`GIT_CONFIG_KEY_${i}`] = k;
    env[`GIT_CONFIG_VALUE_${i}`] = v;
  });
  return env;
}
function parseLsTree(out) {
  const entries = [];
  for (const rec of out.toString("utf8").split("\x00")) {
    if (rec.length === 0)
      continue;
    const tab = rec.indexOf("\t");
    if (tab === -1)
      continue;
    const [mode, type, oid] = rec.slice(0, tab).split(" ");
    if (mode === undefined || type === undefined || oid === undefined)
      continue;
    entries.push({ mode, type, oid, path: rec.slice(tab + 1) });
  }
  return entries;
}
function parseCatFileBatch(out) {
  const objects = new Map;
  let off = 0;
  while (off < out.length) {
    const nl = out.indexOf(10, off);
    if (nl === -1)
      break;
    const header = out.toString("utf8", off, nl).split(" ");
    off = nl + 1;
    if (header[1] === "missing" || header.length < 3)
      continue;
    const size = Number(header[2]);
    if (!Number.isSafeInteger(size) || size < 0 || off + size > out.length)
      break;
    objects.set(header[0] ?? "", out.subarray(off, off + size));
    off += size + 1;
  }
  return objects;
}
var BATCH_BLOB_MAX = 8 * 1024 * 1024;
var BATCH_GROUP_BYTES = 64 * 1024 * 1024;
var PREFETCH_CHUNK = 5000;

class Git {
  runner;
  dir;
  env;
  timeouts;
  constructor(runner, dir, env, timeouts = { fetchMs: 300000, localMs: 120000 }) {
    this.runner = runner;
    this.dir = dir;
    this.env = env;
    this.timeouts = timeouts;
  }
  run(args, opts = {}) {
    return this.runner.run("git", ["-C", this.dir, ...args], {
      env: this.env,
      timeoutMs: opts.timeoutMs ?? this.timeouts.localMs,
      ...opts.input === undefined ? {} : { input: opts.input },
      ...opts.stdout === undefined ? {} : { stdout: opts.stdout }
    });
  }
  async init(remoteUrl) {
    const init = await this.runner.run("git", ["init", "-q", this.dir], { env: this.env, timeoutMs: this.timeouts.localMs });
    if (init.code !== 0)
      return false;
    return (await this.run(["remote", "add", "origin", remoteUrl])).code === 0;
  }
  async fetch(refspecs) {
    const r = await this.run([
      "fetch",
      "--quiet",
      "--filter=blob:none",
      "--no-tags",
      "--no-recurse-submodules",
      "origin",
      ...refspecs
    ], { stdout: "ignore", timeoutMs: this.timeouts.fetchMs });
    return r.code === 0;
  }
  async commit(rev) {
    const r = await this.run(["rev-parse", "--verify", "--quiet", `${rev}^{commit}`]);
    const out = r.stdout.toString("utf8").trim();
    return r.code === 0 && /^[0-9a-f]{40}$/.test(out) ? out : null;
  }
  async mergeBase(a, b) {
    const r = await this.run(["merge-base", a, b]);
    const out = r.stdout.toString("utf8").trim();
    return r.code === 0 && /^[0-9a-f]{40}$/.test(out) ? out : null;
  }
  async revList(from, to, max) {
    const r = await this.run(["rev-list", ...max === null ? [] : [`--max-count=${max}`], `${from}..${to}`]);
    if (r.code !== 0)
      return null;
    return r.stdout.toString("utf8").split(`
`).filter((l) => /^[0-9a-f]{40}$/.test(l));
  }
  async countRange(from, to) {
    const r = await this.run(["rev-list", "--count", `${from}..${to}`]);
    const n = Number(r.stdout.toString("utf8").trim());
    return r.code === 0 && Number.isSafeInteger(n) ? n : null;
  }
  async touched(from, to, path) {
    const r = await this.run(["log", "--full-history", "--format=%H", `${from}..${to}`, "--", path]);
    return r.code === 0 ? r.stdout.toString("utf8").trim().length > 0 : null;
  }
  async lsTree(commit, paths) {
    const r = await this.run(["ls-tree", "-r", "-z", "--full-tree", commit, ...paths === undefined ? [] : ["--", ...paths]]);
    return r.code === 0 ? parseLsTree(r.stdout) : null;
  }
  async prefetch(oids) {
    const unique = [...new Set(oids)];
    for (let i = 0;i < unique.length; i += PREFETCH_CHUNK) {
      const chunk = unique.slice(i, i + PREFETCH_CHUNK);
      const r = await this.runner.run("git", [
        "-C",
        this.dir,
        "-c",
        "fetch.negotiationAlgorithm=noop",
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-write-fetch-head",
        "--no-recurse-submodules",
        "--filter=blob:none",
        "--stdin",
        "origin"
      ], { env: this.env, input: `${chunk.join(`
`)}
`, stdout: "ignore", timeoutMs: this.timeouts.fetchMs });
      if (r.code !== 0)
        return false;
    }
    return true;
  }
  async sizes(oids) {
    const unique = [...new Set(oids)];
    if (unique.length === 0)
      return new Map;
    const r = await this.run(["cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"], { input: `${unique.join(`
`)}
`, timeoutMs: this.timeouts.fetchMs });
    if (r.code !== 0)
      return null;
    const sizes = new Map;
    for (const line of r.stdout.toString("utf8").split(`
`)) {
      const [oid, type, size] = line.split(" ");
      if (oid !== undefined && type === "blob" && size !== undefined)
        sizes.set(oid, Number(size));
    }
    return sizes;
  }
  async readBlobs(oids) {
    const unique = [...new Set(oids)];
    if (unique.length === 0)
      return new Map;
    const r = await this.run(["cat-file", "--batch"], { input: `${unique.join(`
`)}
`, timeoutMs: this.timeouts.fetchMs });
    return r.code === 0 ? parseCatFileBatch(r.stdout) : null;
  }
  async writeBlobs(items) {
    const small = items.filter((i) => i.size <= BATCH_BLOB_MAX);
    const large = items.filter((i) => i.size > BATCH_BLOB_MAX);
    let group = [];
    let groupBytes = 0;
    const flush = async () => {
      if (group.length === 0)
        return true;
      const blobs = await this.readBlobs(group.map((g) => g.oid));
      if (blobs === null)
        return false;
      for (const g of group) {
        const content = blobs.get(g.oid);
        if (content === undefined)
          return false;
        import_node_fs.mkdirSync(import_node_path.dirname(g.dest), { recursive: true, mode: 448 });
        import_node_fs.writeFileSync(g.dest, content, { mode: 384 });
      }
      group = [];
      groupBytes = 0;
      return true;
    };
    for (const item of small) {
      if (groupBytes + item.size > BATCH_GROUP_BYTES && !await flush())
        return false;
      group.push(item);
      groupBytes += item.size;
    }
    if (!await flush())
      return false;
    for (const item of large) {
      import_node_fs.mkdirSync(import_node_path.dirname(item.dest), { recursive: true, mode: 448 });
      const r = await this.run(["cat-file", "blob", item.oid], { stdout: { file: item.dest }, timeoutMs: this.timeouts.fetchMs });
      if (r.code !== 0)
        return false;
    }
    return true;
  }
}

// apps/github-scan-action/src/runner.ts
var import_node_child_process = require("node:child_process");
var import_node_fs2 = require("node:fs");
var DEFAULT_MAX_STDOUT = 256 * 1024 * 1024;
var nodeRunner = {
  run(cmd, args, opts) {
    const started = Date.now();
    return new Promise((resolve) => {
      const mode = opts.stdout ?? "capture";
      let fd = null;
      let settled = false;
      const finish = (r) => {
        if (settled)
          return;
        settled = true;
        if (fd !== null) {
          try {
            import_node_fs2.closeSync(fd);
          } catch {}
          fd = null;
        }
        resolve(r);
      };
      if (typeof mode === "object") {
        try {
          fd = import_node_fs2.openSync(mode.file, "w", 384);
        } catch (err) {
          finish({ code: null, timedOut: false, stdout: Buffer.alloc(0), elapsedMs: 0, error: `cannot open ${mode.file}: ${String(err)}` });
          return;
        }
      }
      const stdoutSpec = mode === "capture" ? "pipe" : mode === "ignore" ? "ignore" : fd;
      let child;
      try {
        child = import_node_child_process.spawn(cmd, [...args], {
          cwd: opts.cwd,
          env: opts.env,
          stdio: [opts.input === undefined ? "ignore" : "pipe", stdoutSpec, "ignore"],
          windowsHide: true
        });
      } catch (err) {
        finish({ code: null, timedOut: false, stdout: Buffer.alloc(0), elapsedMs: Date.now() - started, error: String(err) });
        return;
      }
      const chunks = [];
      let size = 0;
      let overflow = false;
      let timedOut = false;
      const max = opts.maxStdoutBytes ?? DEFAULT_MAX_STDOUT;
      const timer = opts.timeoutMs === undefined ? null : setTimeout(() => {
        timedOut = true;
        child.kill("SIGKILL");
      }, opts.timeoutMs);
      child.stdout?.on("data", (c) => {
        size += c.length;
        if (size > max) {
          if (!overflow) {
            overflow = true;
            child.kill("SIGKILL");
          }
          return;
        }
        chunks.push(c);
      });
      child.on("error", (err) => {
        if (child.pid === undefined) {
          if (timer !== null)
            clearTimeout(timer);
          finish({ code: null, timedOut: false, stdout: Buffer.alloc(0), elapsedMs: Date.now() - started, error: String(err) });
        }
      });
      if (opts.input !== undefined && child.stdin !== null) {
        child.stdin.on("error", () => {});
        child.stdin.end(opts.input);
      }
      child.on("close", (code) => {
        if (timer !== null)
          clearTimeout(timer);
        finish({
          code: timedOut || overflow ? null : code,
          timedOut,
          stdout: Buffer.concat(chunks),
          elapsedMs: Date.now() - started,
          ...overflow ? { error: `stdout exceeded ${max} bytes` } : {}
        });
      });
    });
  }
};

// apps/github-scan-action/src/scanner.ts
var import_node_fs5 = require("node:fs");
var import_node_path2 = require("node:path");

// apps/github-scan-action/src/evidence.ts
var import_node_fs3 = require("node:fs");
var EVIDENCE_MAX_FILE_BYTES = 1024 * 1024;
var EVIDENCE_MAX_TOTAL_BYTES = 64 * 1024 * 1024;
var EVIDENCE_CONTEXT_LINES = 2;
var BLOB_GROUP_BYTES = 8 * 1024 * 1024;
function secretFindingKey(f) {
  return `${f.ruleId}\x00${f.path}\x00${f.startLine}\x00${f.endLine}\x00${f.commitSha}\x00${f.valueDigest}`;
}
function secretTier(ruleId) {
  return ruleId === "private-key" ? 1 : 0;
}
var VALUE_CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/g;
var LINE_CONTROL = /[\x00-\x08\x0a-\x1f\x7f]/g;
var REPLACEMENT = "�";
function bytes(s) {
  return Buffer.byteLength(s, "utf8");
}
function utf8Prefix(s, max) {
  if (bytes(s) <= max)
    return s;
  const buf = Buffer.from(s, "utf8");
  let end = max;
  while (end > 0 && ((buf[end] ?? 0) & 192) === 128)
    end--;
  return buf.subarray(0, end).toString("utf8");
}
function evidenceValue(raw) {
  const clean = raw.replace(/\r\n/g, `
`).replace(VALUE_CONTROL, REPLACEMENT);
  const value = utf8Prefix(clean, EVIDENCE_LIMITS.maxValueBytes);
  return { value, valueTruncated: value.length < clean.length };
}
function cleanLine(line) {
  return (line.endsWith("\r") ? line.slice(0, -1) : line).replace(LINE_CONTROL, REPLACEMENT);
}
function cutLine(line, fragment) {
  const max = EVIDENCE_LIMITS.maxLineBytes;
  const buf = Buffer.from(line, "utf8");
  if (buf.length <= max)
    return line;
  const at = fragment === null || fragment.length === 0 ? -1 : buf.indexOf(fragment, 0, "utf8");
  if (at === -1)
    return utf8Prefix(line, max);
  const centre = at + Math.floor(Math.min(bytes(fragment), max) / 2);
  let start = Math.max(0, Math.min(centre - Math.floor(max / 2), buf.length - max));
  while (start < buf.length && ((buf[start] ?? 0) & 192) === 128)
    start++;
  return utf8Prefix(buf.subarray(start).toString("utf8"), max);
}
function windowOf(startLine, endLine, lineCount) {
  if (startLine < 1 || startLine > lineCount)
    return null;
  const end = Math.min(Math.max(endLine, startLine), lineCount);
  const max = EVIDENCE_LIMITS.maxLines;
  const own = end - startLine + 1;
  if (own >= max)
    return { first: startLine, last: startLine + max - 1 };
  let before = Math.min(EVIDENCE_CONTEXT_LINES, startLine - 1);
  let after = Math.min(EVIDENCE_CONTEXT_LINES, lineCount - end);
  while (before + own + after > max) {
    if (after >= before)
      after--;
    else
      before--;
  }
  return { first: startLine - before, last: end + after };
}
function splitLines(text) {
  const lines = text.split(`
`);
  if (lines.length > 1 && lines[lines.length - 1] === "")
    lines.pop();
  return lines;
}
function windowLines(text, f, rawValue) {
  const lines = splitLines(text);
  const w = windowOf(f.startLine, f.endLine, lines.length);
  if (w === null)
    return null;
  const parts = rawValue.replace(/\r\n/g, `
`).split(`
`).map(cleanLine);
  const out = [];
  for (let n = w.first;n <= w.last; n++) {
    const line = cleanLine(lines[n - 1] ?? "");
    const own = n >= f.startLine && n <= f.endLine;
    const fragment = own ? (parts.length === 1 ? parts[0] : parts[n - f.startLine]) ?? null : null;
    out.push({ n, text: cutLine(line, fragment) });
  }
  return out;
}
function serialisedBytes(e) {
  return bytes(JSON.stringify(e));
}
function capEvidence(e, f) {
  const max = EVIDENCE_LIMITS.maxEvidenceBytes;
  if (serialisedBytes(e) <= max)
    return e;
  if (e.lines !== undefined) {
    const own = e.lines.filter((l) => l.n >= f.startLine && l.n <= f.endLine);
    if (own.length > 0) {
      const shrunk = { value: e.value, valueTruncated: e.valueTruncated, lines: own };
      if (serialisedBytes(shrunk) <= max)
        return shrunk;
    }
  }
  return { value: e.value, valueTruncated: e.valueTruncated, omitted: "too_large" };
}
function acceptedEvidence(e, f) {
  const capped = capEvidence(e, f);
  if (SecretEvidenceZ.safeParse(capped).success)
    return capped;
  const bare = { value: capped.value, valueTruncated: capped.valueTruncated, omitted: "unreadable" };
  return SecretEvidenceZ.safeParse(bare).success ? bare : undefined;
}
function buildEvidence(content, f, rawValue) {
  const v = evidenceValue(rawValue);
  if (typeof content === "string")
    return { ...v, omitted: content };
  const text = decodeText(content);
  if (text === null)
    return { ...v, omitted: "binary" };
  const lines = windowLines(text, f, rawValue);
  if (lines === null || lines.length === 0)
    return { ...v, omitted: "unreadable" };
  return capEvidence({ ...v, lines }, f);
}
function decodeText(content) {
  if (content.includes(0))
    return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(content);
  } catch {
    return null;
  }
}
function bySource(items, source) {
  const groups = new Map;
  for (const i of items) {
    const s = source(i);
    let g = groups.get(s);
    if (g === undefined) {
      g = { source: s, items: [], tier: Number.POSITIVE_INFINITY };
      groups.set(s, g);
    }
    g.items.push(i);
    g.tier = Math.min(g.tier, secretTier(i.finding.ruleId));
  }
  return [...groups.values()].sort((a, b) => a.tier - b.tier || ((a.source ?? "") < (b.source ?? "") ? -1 : (a.source ?? "") > (b.source ?? "") ? 1 : 0));
}

class EvidenceCollector {
  limits;
  index = new Map;
  budget;
  constructor(limits = { maxFileBytes: EVIDENCE_MAX_FILE_BYTES, maxTotalBytes: EVIDENCE_MAX_TOTAL_BYTES }) {
    this.limits = limits;
    this.budget = limits.maxTotalBytes;
  }
  get remaining() {
    return this.budget;
  }
  put(i, e) {
    const k = secretFindingKey(i.finding);
    if (!this.index.has(k))
      this.index.set(k, e);
  }
  omit(items, why) {
    for (const i of items)
      this.put(i, buildEvidence(why, i.finding, i.value));
  }
  fill(items, content) {
    for (const i of items)
      this.put(i, buildEvidence(content, i.finding, i.value));
  }
  take(size) {
    if (size > this.limits.maxFileBytes)
      return "file_too_large";
    if (size > this.budget)
      return "unreadable";
    this.budget -= size;
    return null;
  }
  addFromFiles(items) {
    for (const g of bySource(items, (i) => i.file)) {
      if (g.source === null) {
        this.omit(g.items, "unreadable");
        continue;
      }
      let size;
      try {
        size = import_node_fs3.statSync(g.source).size;
      } catch {
        this.omit(g.items, "unreadable");
        continue;
      }
      const refused = this.take(size);
      if (refused !== null) {
        this.omit(g.items, refused);
        continue;
      }
      let content;
      try {
        content = import_node_fs3.readFileSync(g.source);
      } catch {
        this.omit(g.items, "unreadable");
        continue;
      }
      this.fill(g.items, content);
    }
  }
  async addFromBlobs(items, git) {
    const groups = bySource(items, (i) => i.oid);
    const oids = groups.map((g) => g.source).filter((o) => o !== null);
    const sizes = oids.length === 0 ? new Map : await git.sizes(oids);
    const toRead = [];
    for (const g of groups) {
      const size = g.source === null ? undefined : sizes?.get(g.source);
      if (g.source === null || size === undefined) {
        this.omit(g.items, "unreadable");
        continue;
      }
      const refused = this.take(size);
      if (refused !== null) {
        this.omit(g.items, refused);
        continue;
      }
      toRead.push({ oid: g.source, size, items: g.items });
    }
    let batch = [];
    let batchBytes = 0;
    const flush = async () => {
      if (batch.length === 0)
        return;
      const blobs = await git.readBlobs(batch.map((b) => b.oid));
      for (const b of batch) {
        const content = blobs?.get(b.oid);
        if (content === undefined)
          this.omit(b.items, "unreadable");
        else
          this.fill(b.items, content);
      }
      batch = [];
      batchBytes = 0;
    };
    for (const r of toRead) {
      if (batchBytes + r.size > BLOB_GROUP_BYTES)
        await flush();
      batch.push(r);
      batchBytes += r.size;
    }
    await flush();
  }
}

// apps/github-scan-action/src/gitleaks.ts
var import_node_crypto2 = require("node:crypto");
var GITLEAKS_TIMEOUT_S = 600;
var MERGE_DIFF_OPTION = "--diff-merges=remerge";
function commonArgs(configPath, reportPath) {
  return [
    "--config",
    configPath,
    "--ignore-gitleaks-allow",
    "--gitleaks-ignore-path",
    "/dev/null",
    "--report-format",
    "json",
    "--report-path",
    reportPath,
    "--exit-code",
    "0",
    "--timeout",
    String(GITLEAKS_TIMEOUT_S),
    "--no-banner",
    "--log-level",
    "error"
  ];
}
function gitleaksGitArgs(o) {
  const logOpts = [
    MERGE_DIFF_OPTION,
    ...o.maxCount === null ? [] : [`--max-count=${o.maxCount}`],
    `${o.range.from}..${o.range.to}`
  ].join(" ");
  return ["git", ...commonArgs(o.configPath, o.reportPath), `--log-opts=${logOpts}`, o.repoDir];
}
function gitleaksDirArgs(o) {
  return ["dir", ...commonArgs(o.configPath, o.reportPath), o.source];
}
function parseGitleaksReport(text) {
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return null;
  }
  if (!Array.isArray(data))
    return null;
  const out = [];
  for (const item of data) {
    if (item === null || typeof item !== "object")
      return null;
    const f = item;
    const secret = typeof f.Secret === "string" && f.Secret.length > 0 ? f.Secret : typeof f.Match === "string" ? f.Match : "";
    if (typeof f.RuleID !== "string" || typeof f.File !== "string" || secret.length === 0)
      return null;
    const startLine = typeof f.StartLine === "number" && Number.isFinite(f.StartLine) ? Math.max(1, Math.trunc(f.StartLine)) : 1;
    const endLineRaw = typeof f.EndLine === "number" && Number.isFinite(f.EndLine) ? Math.trunc(f.EndLine) : startLine;
    out.push({
      ruleId: f.RuleID,
      file: f.File,
      startLine,
      endLine: Math.max(startLine, endLineRaw),
      commit: typeof f.Commit === "string" ? f.Commit : "",
      value: secret
    });
  }
  return out;
}
function treeRelativePath(file, prefixes) {
  const normalised = file.replace(/\\/g, "/");
  for (const p of prefixes) {
    const withSlash = p.endsWith("/") ? p : `${p}/`;
    if (normalised.startsWith(withSlash))
      return normalised.slice(withSlash.length);
  }
  return null;
}
function digestSecret(value) {
  return import_node_crypto2.createHash("sha256").update(value, "utf8").digest("hex");
}
function toSecretFinding(raw, inHeadTree) {
  const candidate = {
    ruleId: raw.ruleId,
    path: raw.path,
    startLine: raw.startLine,
    endLine: raw.endLine,
    commitSha: raw.commit,
    valueDigest: digestSecret(raw.value),
    inHeadTree
  };
  const parsed = SecretFinding.safeParse(candidate);
  if (parsed.success)
    return { ok: true, finding: parsed.data };
  const tooLong = Buffer.byteLength(raw.path, "utf8") > LIMITS.maxPathBytes;
  return { ok: false, reason: tooLong ? "output_too_large" : "upstream_error" };
}

// apps/github-scan-action/src/osv.ts
var LOCKFILE_BASENAMES = [
  "Cargo.lock",
  "Gemfile.lock",
  "Pipfile.lock",
  "buildscript-gradle.lockfile",
  "bun.lock",
  "cabal.project.freeze",
  "composer.lock",
  "conan.lock",
  "deps.json",
  "gems.locked",
  "go.mod",
  "gradle.lockfile",
  "mix.lock",
  "package-lock.json",
  "packages.config",
  "packages.lock.json",
  "pdm.lock",
  "pnpm-lock.yaml",
  "poetry.lock",
  "pom.xml",
  "pubspec.lock",
  "pylock.toml",
  "renv.lock",
  "requirements.txt",
  "stack.yaml.lock",
  "uv.lock",
  "verification-metadata.xml",
  "yarn.lock"
];
var LOCKFILES = new Set(LOCKFILE_BASENAMES);
function basenameOf(path) {
  const i = path.lastIndexOf("/");
  return i === -1 ? path : path.slice(i + 1);
}
function isLockfile(path) {
  return LOCKFILES.has(basenameOf(path));
}
var OSV_EXIT = { clean: 0, vulnerable: 1, error: 127, noPackages: 128, apiFailed: 129 };
var OSV_TIMEOUT_S = 300;
function osvArgs(o) {
  return [
    "scan",
    "source",
    "--format",
    "json",
    "--output-file",
    o.outputPath,
    "--config",
    o.configPath,
    "--no-resolve",
    "--no-ignore",
    "--no-call-analysis=all",
    ...o.allPackages ? ["--all-packages"] : [],
    ...o.lockfiles.flatMap((p) => ["-L", `${basenameOf(p)}:${p}`])
  ];
}
function strings(v) {
  return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
}
function severityOf(v) {
  const n = typeof v === "number" ? v : typeof v === "string" && v.trim().length > 0 ? Number(v) : Number.NaN;
  return Number.isFinite(n) && n >= 0 ? n : -1;
}
function parseOsvJson(text) {
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return null;
  }
  if (data === null || typeof data !== "object")
    return null;
  const results = data.results;
  if (!Array.isArray(results))
    return null;
  const out = [];
  for (const r of results) {
    if (r === null || typeof r !== "object")
      return null;
    const source = r.source;
    if (source === undefined || typeof source.path !== "string")
      return null;
    const packages = [];
    const rawPackages = r.packages;
    for (const p of Array.isArray(rawPackages) ? rawPackages : []) {
      if (p === null || typeof p !== "object")
        continue;
      const pkg = p.package;
      if (pkg === undefined || pkg === null)
        continue;
      const groups = [];
      const rawGroups = p.groups;
      if (Array.isArray(rawGroups) && rawGroups.length > 0) {
        for (const g of rawGroups) {
          if (g === null || typeof g !== "object")
            continue;
          groups.push({
            ids: [...strings(g.ids), ...strings(g.aliases)],
            severity: severityOf(g.max_severity)
          });
        }
      } else {
        const vulns = p.vulnerabilities;
        for (const v of Array.isArray(vulns) ? vulns : []) {
          if (v === null || typeof v !== "object")
            continue;
          const id = v.id;
          groups.push({
            ids: [...typeof id === "string" ? [id] : [], ...strings(v.aliases)],
            severity: -1
          });
        }
      }
      const kept = groups.filter((g) => g.ids.length > 0);
      packages.push({
        ecosystem: typeof pkg.ecosystem === "string" ? pkg.ecosystem : "",
        name: typeof pkg.name === "string" ? pkg.name : "",
        version: typeof pkg.version === "string" ? pkg.version : "",
        advisoryGroups: kept.map((g) => g.ids),
        groupSeverities: kept.map((g) => g.severity)
      });
    }
    out.push({ path: source.path, packages });
  }
  return out;
}
function advisoryIdsOf(group) {
  const out = [];
  for (const id of group) {
    if (out.length === 16)
      break;
    if (!out.includes(id) && AdvisoryId.safeParse(id).success)
      out.push(id);
  }
  return out;
}
function sideRelativePath(sourcePath, roots) {
  const p = sourcePath.startsWith("/") ? sourcePath : `/${sourcePath}`;
  for (const root of roots) {
    const r = root.endsWith("/") ? root : `${root}/`;
    if (p.startsWith(r))
      return p.slice(r.length);
  }
  return null;
}

// apps/github-scan-action/src/lockUsage.ts
var SCOPE_ORDER = ["prod", "dev", "optional"];
var SEPARATOR = " › ";
var UNKNOWN_USAGE = { relation: "unknown", scopes: ["unknown"], via: [] };

class GraphBuilder {
  nodes = new Map;
  importers = new Map;
  node(id, name, version) {
    let n = this.nodes.get(id);
    if (n === undefined) {
      n = { name, version, deps: [] };
      this.nodes.set(id, n);
    }
    return n;
  }
  importerEdge(to, importer, scope) {
    const list = this.importers.get(to) ?? [];
    if (!list.some((e) => e.importer === importer && e.scope === scope))
      list.push({ importer, scope });
    this.importers.set(to, list);
  }
  build() {
    return { nodes: this.nodes, importers: this.importers };
  }
}
function isRecord(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function keysOf(v) {
  return isRecord(v) ? Object.keys(v) : [];
}
var DEP_FIELDS = [
  ["dependencies", "prod"],
  ["devDependencies", "dev"],
  ["optionalDependencies", "optional"]
];
function parseJsonc(text) {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"')
        j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== `
`)
        i++;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end === -1 ? text.length : end + 2;
    } else if (c === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j]))
        j++;
      if (text[j] !== "}" && text[j] !== "]")
        out += c;
      i++;
    } else {
      out += c;
      i++;
    }
  }
  try {
    return JSON.parse(out);
  } catch {
    return null;
  }
}
function splitSpec(spec) {
  const at = spec.lastIndexOf("@");
  if (at <= 0)
    return null;
  return { name: spec.slice(0, at), version: spec.slice(at + 1) };
}
function nameSegments(key) {
  const parts = key.split("/");
  const out = [];
  for (let i = 0;i < parts.length; i++) {
    const p = parts[i];
    if (p.startsWith("@") && i + 1 < parts.length) {
      out.push(`${p}/${parts[i + 1]}`);
      i++;
    } else {
      out.push(p);
    }
  }
  return out;
}
function bunLockGraph(text) {
  const data = parseJsonc(text);
  if (!isRecord(data) || !isRecord(data.packages))
    return null;
  const workspaces = isRecord(data.workspaces) ? data.workspaces : {};
  const packages = data.packages;
  const g = new GraphBuilder;
  const workspaceNames = new Map;
  for (const [path, w] of Object.entries(workspaces)) {
    if (isRecord(w) && typeof w.name === "string")
      workspaceNames.set(path, w.name);
  }
  const resolve = (fromSegments, dep) => {
    for (let i = fromSegments.length;i >= 0; i--) {
      const key = [...fromSegments.slice(0, i), dep].join("/");
      if (key in packages)
        return key;
    }
    return null;
  };
  const metaOf = (entry) => {
    for (let i = 1;i < entry.length; i++)
      if (isRecord(entry[i]))
        return entry[i];
    return {};
  };
  for (const [key, entry] of Object.entries(packages)) {
    if (!Array.isArray(entry) || typeof entry[0] !== "string")
      continue;
    const spec = splitSpec(entry[0]);
    if (spec === null)
      continue;
    const node = g.node(key, spec.name, spec.version);
    const wsPath = spec.version.startsWith("workspace:") ? spec.version.slice("workspace:".length) : null;
    const meta = wsPath !== null && isRecord(workspaces[wsPath]) ? workspaces[wsPath] : metaOf(entry);
    const segments = nameSegments(key);
    for (const field of ["dependencies", "optionalDependencies", "peerDependencies"]) {
      for (const dep of keysOf(meta[field])) {
        const to = resolve(segments, dep);
        if (to !== null && !node.deps.includes(to))
          node.deps.push(to);
      }
    }
  }
  for (const [path, w] of Object.entries(workspaces)) {
    if (!isRecord(w))
      continue;
    const label = path === "" ? "." : path;
    const prefix = path === "" ? [] : [workspaceNames.get(path) ?? ""];
    for (const [field, scope] of DEP_FIELDS) {
      for (const dep of keysOf(w[field])) {
        const to = (prefix[0] ? resolve(prefix, dep) : null) ?? resolve([], dep);
        if (to !== null)
          g.importerEdge(to, label, scope);
      }
    }
  }
  return g.build();
}
function packageLockGraph(text) {
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isRecord(data) || !isRecord(data.packages))
    return null;
  const version = data.lockfileVersion;
  if (version !== 2 && version !== 3)
    return null;
  const packages = data.packages;
  const g = new GraphBuilder;
  const target = (path) => {
    const e = packages[path];
    return isRecord(e) && e.link === true && typeof e.resolved === "string" ? e.resolved : path;
  };
  const resolve = (from, dep) => {
    let dir = from;
    for (;; ) {
      const candidate = dir === "" ? `node_modules/${dep}` : `${dir}/node_modules/${dep}`;
      if (candidate in packages)
        return target(candidate);
      if (dir === "")
        return null;
      const i = dir.lastIndexOf("/node_modules/");
      dir = i !== -1 ? dir.slice(0, i) : "";
    }
  };
  const isInstalled = (path) => path.startsWith("node_modules/") || path.includes("/node_modules/");
  for (const [path, e] of Object.entries(packages)) {
    if (!isRecord(e) || e.link === true)
      continue;
    const name = typeof e.name === "string" ? e.name : isInstalled(path) ? path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length) : path;
    const v = typeof e.version === "string" ? e.version : "";
    const node = g.node(path, name, v);
    for (const field of ["dependencies", "optionalDependencies", "peerDependencies"]) {
      for (const dep of keysOf(e[field])) {
        const to = resolve(path, dep);
        if (to !== null && to !== path && !node.deps.includes(to))
          node.deps.push(to);
      }
    }
    if (!isInstalled(path)) {
      const label = path === "" ? "." : path;
      for (const [field, scope] of DEP_FIELDS) {
        for (const dep of keysOf(e[field])) {
          const to = resolve(path, dep);
          if (to !== null)
            g.importerEdge(to, label, scope);
        }
      }
    }
  }
  return g.build();
}
function parseYamlMappings(text) {
  const root = {};
  const stack = [{ indent: -1, obj: root }];
  for (const raw of text.split(`
`)) {
    const line = raw.replace(/\r$/, "");
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#") || trimmed === "---" || trimmed.startsWith("- ") || trimmed === "-")
      continue;
    const indent = line.length - line.trimStart().length;
    const m = /^('(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^'"].*?)\s*:(?:\s+(.*))?$/.exec(trimmed);
    if (m === null)
      continue;
    const key = unquote(m[1]);
    const value = m[2]?.replace(/\s+#.*$/, "").trim();
    while (stack.length > 1 && stack[stack.length - 1].indent >= indent)
      stack.pop();
    const parent = stack[stack.length - 1].obj;
    if (value === undefined || value.length === 0 || value === "|" || value === ">" || value === "|-" || value === ">-") {
      const child = {};
      parent[key] = child;
      stack.push({ indent, obj: child });
    } else {
      parent[key] = unquote(value);
    }
  }
  return root;
}
function unquote(s) {
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'"))
    return s.slice(1, -1).replace(/''/g, "'");
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  return s;
}
function pnpmKeyParts(key) {
  const k = key.startsWith("/") ? key.slice(1) : key;
  const base = k.includes("(") ? k.slice(0, k.indexOf("(")) : k;
  const at = splitSpec(base);
  const plainName = (n) => n.startsWith("@") ? n.split("/").length === 2 : !n.includes("/");
  if (at !== null && plainName(at.name) && !at.version.includes("/"))
    return { name: at.name, version: at.version };
  const segs = nameSegments(base);
  if (segs.length === 2)
    return { name: segs[0], version: segs[1].split("_")[0] };
  return null;
}
function pnpmLockGraph(text) {
  const doc = parseYamlMappings(text);
  const lockfileVersion = typeof doc.lockfileVersion === "string" ? doc.lockfileVersion : "";
  if (lockfileVersion === "")
    return null;
  const major = Number.parseFloat(lockfileVersion);
  const v9 = major >= 9;
  const entries = v9 ? doc.snapshots : doc.packages;
  const packages = isRecord(entries) ? entries : {};
  const g = new GraphBuilder;
  const idOf = (dep, version) => {
    if (version.startsWith("link:") || version.startsWith("file:"))
      return null;
    const alias = /^(@?[^@(]+)@(\d.*)$/.exec(version);
    const spec = alias !== null ? `${alias[1]}@${alias[2]}` : `${dep}@${version}`;
    const candidates = v9 ? [spec] : [`/${spec}`, version.startsWith("/") ? version : `/${dep}/${version}`];
    for (const c of candidates)
      if (c in packages)
        return c;
    return null;
  };
  for (const [key, e] of Object.entries(packages)) {
    const parts = pnpmKeyParts(key);
    if (parts === null)
      continue;
    const node = g.node(key, parts.name, parts.version);
    if (!isRecord(e))
      continue;
    for (const field of ["dependencies", "optionalDependencies"]) {
      const deps = e[field];
      if (!isRecord(deps))
        continue;
      for (const [dep, v] of Object.entries(deps)) {
        if (typeof v !== "string")
          continue;
        const to = idOf(dep, v);
        if (to !== null && to !== key && !node.deps.includes(to))
          node.deps.push(to);
      }
    }
  }
  const importers = isRecord(doc.importers) ? Object.entries(doc.importers).filter((x) => isRecord(x[1])) : [[".", doc]];
  const importerIds = new Map;
  for (const [path] of importers) {
    const id = `importer:${path}`;
    importerIds.set(path, id);
    g.node(id, path, "workspace");
  }
  for (const [path, imp] of importers) {
    const self = g.node(importerIds.get(path), path, "workspace");
    for (const [field, scope] of DEP_FIELDS) {
      const deps = imp[field];
      if (!isRecord(deps))
        continue;
      for (const [dep, raw] of Object.entries(deps)) {
        const version = isRecord(raw) ? typeof raw.version === "string" ? raw.version : "" : typeof raw === "string" ? raw : "";
        let to;
        if (version.startsWith("link:")) {
          to = importerIds.get(joinPath(path, version.slice("link:".length))) ?? null;
        } else {
          to = idOf(dep, version);
        }
        if (to === null)
          continue;
        g.importerEdge(to, path, scope);
        if (scope !== "dev" && !self.deps.includes(to))
          self.deps.push(to);
      }
    }
  }
  return g.build();
}
function joinPath(base, rel) {
  const out = base === "." ? [] : base.split("/");
  for (const seg of rel.split("/")) {
    if (seg === "" || seg === ".")
      continue;
    if (seg === "..")
      out.pop();
    else
      out.push(seg);
  }
  return out.length === 0 ? "." : out.join("/");
}
function lockGraph(path, text) {
  switch (basenameOf(path)) {
    case "bun.lock":
      return bunLockGraph(text);
    case "package-lock.json":
      return packageLockGraph(text);
    case "pnpm-lock.yaml":
      return pnpmLockGraph(text);
    default:
      return null;
  }
}
function sameVersion(nodeVersion, version) {
  if (nodeVersion === version)
    return true;
  const base = nodeVersion.includes("(") ? nodeVersion.slice(0, nodeVersion.indexOf("(")) : nodeVersion;
  return base === version;
}
var PARENTS = new WeakMap;
function parentsOf(graph) {
  let parents = PARENTS.get(graph);
  if (parents === undefined) {
    parents = new Map;
    for (const [id, n] of graph.nodes) {
      for (const d of n.deps) {
        const list = parents.get(d) ?? [];
        list.push(id);
        parents.set(d, list);
      }
    }
    PARENTS.set(graph, parents);
  }
  return parents;
}
function usageOf(graph, name, version) {
  if (graph === null)
    return UNKNOWN_USAGE;
  const parents = parentsOf(graph);
  const targets = [...graph.nodes].filter(([, n]) => n.name === name && sameVersion(n.version, version)).map(([id]) => id);
  if (targets.length === 0)
    return UNKNOWN_USAGE;
  const next = new Map(targets.map((t) => [t, null]));
  const queue = [...targets];
  const scopes = new Set;
  const via = [];
  let direct = false;
  const label = (id) => {
    const n = graph.nodes.get(id);
    return n === undefined ? id : n.version === "workspace" ? n.name : `${n.name}@${n.version}`;
  };
  for (let qi = 0;qi < queue.length; qi++) {
    const id = queue[qi];
    for (const edge of graph.importers.get(id) ?? []) {
      scopes.add(edge.scope);
      if (next.get(id) === null)
        direct = true;
      if (via.length < EVIDENCE_LIMITS.maxVia) {
        const chain = [edge.importer];
        for (let cur = id;cur !== null && cur !== undefined; cur = next.get(cur))
          chain.push(label(cur));
        const text = chain.join(SEPARATOR);
        if (!via.includes(text) && Buffer.byteLength(text, "utf8") <= EVIDENCE_LIMITS.maxViaBytes && !/[\x00-\x1f\x7f]/.test(text)) {
          via.push(text);
        }
      }
    }
    for (const p of parents.get(id) ?? []) {
      if (next.has(p))
        continue;
      next.set(p, id);
      queue.push(p);
    }
  }
  if (scopes.size === 0)
    return { relation: "unknown", scopes: ["unknown"], via };
  return { relation: direct ? "direct" : "transitive", scopes: SCOPE_ORDER.filter((s) => scopes.has(s)), via };
}

// apps/github-scan-action/src/output.ts
var RANK = { complete: 0, incomplete_input: 1, failed: 2 };
function worse(a, b) {
  return RANK[b.coverage] > RANK[a.coverage] ? b : a;
}
function incomplete(reason) {
  return { coverage: "incomplete_input", reason };
}
function failed(reason) {
  return { coverage: "failed", reason };
}
function vulnIdentity(v) {
  return `${v.manifestPath}\x00${v.ecosystem}\x00${v.package}\x00${v.version}\x00${[...v.advisoryIds].sort().join(",")}`;
}
function usageKey(v) {
  return `${v.manifestPath}\x00${v.ecosystem}\x00${v.package}\x00${v.version}`;
}
function severityIndex(vulns) {
  const out = new Map;
  for (const v of vulns) {
    const k = vulnIdentity(v);
    out.set(k, Math.max(out.get(k) ?? -1, v.maxSeverity ?? -1));
  }
  return out;
}
function vulnKey(v) {
  return `${v.manifestPath}\x00${v.ecosystem}\x00${v.package}`;
}
function markIntroduced(head, base) {
  const seen = new Map;
  for (const b of base ?? []) {
    const k = vulnKey(b);
    let ids = seen.get(k);
    if (ids === undefined) {
      ids = new Set;
      seen.set(k, ids);
    }
    for (const id of b.advisoryIds)
      ids.add(id);
  }
  return head.map((h) => {
    const ids = base === null ? undefined : seen.get(vulnKey(h));
    const introduced = ids === undefined || !h.advisoryIds.some((id) => ids.has(id));
    return {
      advisoryIds: [...h.advisoryIds],
      ecosystem: h.ecosystem,
      package: h.package,
      version: h.version,
      manifestPath: h.manifestPath,
      introduced
    };
  });
}
function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}
function secretOrder(a, b) {
  return secretTier(a.ruleId) - secretTier(b.ruleId) || compareStrings(a.path, b.path) || a.startLine - b.startLine || compareStrings(a.commitSha, b.commitSha) || compareStrings(a.ruleId, b.ruleId) || compareStrings(a.valueDigest, b.valueDigest) || Number(b.inHeadTree) - Number(a.inHeadTree);
}
function vulnOrder(severity) {
  const sev = (v) => severity?.get(vulnIdentity(v)) ?? -1;
  return (a, b) => sev(b) - sev(a) || baseVulnOrder(a, b);
}
function baseVulnOrder(a, b) {
  return compareStrings(a.manifestPath, b.manifestPath) || compareStrings(a.ecosystem, b.ecosystem) || compareStrings(a.package, b.package) || compareStrings(a.version, b.version) || compareStrings(a.advisoryIds.join(","), b.advisoryIds.join(","));
}
function withoutEvidence(f) {
  if (f.evidence === undefined)
    return f;
  const { evidence: _evidence, ...rest } = f;
  return rest;
}
function withoutUsage(f) {
  if (f.usage === undefined)
    return f;
  const { usage: _usage, ...rest } = f;
  return rest;
}
function dedupe(items, key) {
  const out = new Map;
  for (const i of items) {
    const k = key(i);
    if (!out.has(k))
      out.set(k, i);
  }
  return [...out.values()];
}
function buildScanOutput(p) {
  let secretsCov = { coverage: p.secrets.coverage, reason: p.secrets.reason };
  let secrets = dedupe(p.secrets.findings.map(withoutEvidence), secretFindingKey).sort(secretOrder);
  if (secrets.length > LIMITS.maxFindingsPerTool) {
    secrets = secrets.slice(0, LIMITS.maxFindingsPerTool);
    secretsCov = worse(secretsCov, incomplete("too_many_findings"));
  }
  const evidence = p.secrets.evidence;
  if (evidence !== undefined) {
    secrets = secrets.map((f) => {
      const e = evidence.get(secretFindingKey(f));
      const accepted = e === undefined ? undefined : acceptedEvidence(e, f);
      return accepted === undefined ? f : { ...f, evidence: accepted };
    });
  }
  let headCov = p.vulnerabilities.head;
  let vulns = dedupe(p.vulnerabilities.findings.map(withoutUsage), vulnIdentity).sort(vulnOrder(p.vulnerabilities.severity));
  if (vulns.length > LIMITS.maxFindingsPerTool) {
    vulns = vulns.slice(0, LIMITS.maxFindingsPerTool);
    headCov = worse(headCov, incomplete("too_many_findings"));
  }
  const usage = p.vulnerabilities.usage;
  if (usage !== undefined) {
    vulns = vulns.map((f) => {
      const u = usage.get(usageKey(f));
      return u !== undefined && VulnUsageZ.safeParse(u).success ? { ...f, usage: u } : f;
    });
  }
  const out = {
    version: REPORT_VERSION,
    scanResult: "success",
    commits: p.commits.slice(0, LIMITS.maxCommits),
    secrets: {
      coverage: secretsCov.coverage,
      reason: secretsCov.coverage === "complete" ? "none" : secretsCov.reason,
      tool: { name: "gitleaks", version: p.secrets.version },
      findings: secrets
    },
    vulnerabilities: {
      coverage: { head: headCov.coverage, base: p.vulnerabilities.base },
      reason: {
        head: headCov.coverage === "complete" ? "none" : headCov.reason,
        base: p.vulnerabilities.base === "incomplete" ? "base_unavailable" : "none"
      },
      manifests: p.vulnerabilities.manifests.slice(0, 2 * LIMITS.maxLockfiles),
      tool: { name: "osv-scanner", version: p.vulnerabilities.version },
      queriedAt: p.vulnerabilities.queriedAt,
      findings: vulns
    },
    treeScanned: p.treeScanned
  };
  if (p.inventory !== undefined) {
    if (p.inventory === "omitted") {
      out.inventory = "omitted";
    } else {
      const rows = dedupe(p.inventory, (r) => `${r.manifestPath}\x00${r.ecosystem}\x00${r.package}\x00${r.version}`).sort((a, b) => compareStrings(a.manifestPath, b.manifestPath) || compareStrings(a.ecosystem, b.ecosystem) || compareStrings(a.package, b.package) || compareStrings(a.version, b.version));
      out.inventory = rows.length > LIMITS.maxInventory ? "omitted" : rows;
    }
  }
  if (out.secrets.coverage !== "complete" && out.secrets.reason === "none")
    out.secrets.reason = "upstream_error";
  if (out.vulnerabilities.coverage.head !== "complete" && out.vulnerabilities.reason.head === "none") {
    out.vulnerabilities.reason.head = "upstream_error";
  }
  return out;
}
var IDENTITY_HEADROOM_BYTES = 8 * 1024;
var DEFAULT_BUDGET = {
  maxJsonBytes: LIMITS.maxBodyBytes - IDENTITY_HEADROOM_BYTES,
  maxEncodedChars: LIMITS.maxChunkChars * LIMITS.maxChunks
};
function encodeWithin(json, budget, sealer) {
  if (Buffer.byteLength(json, "utf8") > budget.maxJsonBytes)
    return null;
  let chunks;
  try {
    chunks = encodeScanOutput(json, sealer);
  } catch (err) {
    if (err instanceof RangeError)
      return null;
    throw err;
  }
  const total = chunks.reduce((n, c) => n + c.length, 0);
  return total > budget.maxEncodedChars ? null : chunks;
}
function findingsWeight(o, tool) {
  return JSON.stringify(tool === "secrets" ? o.secrets.findings : o.vulnerabilities.findings).length;
}
function dropFindings(o, tool) {
  if (tool === "secrets") {
    const s = o.secrets;
    return s.coverage === "failed" ? { ...o, secrets: { ...s, findings: [] } } : { ...o, secrets: { ...s, coverage: "incomplete_input", reason: "output_too_large", findings: [] } };
  }
  const v = o.vulnerabilities;
  return v.coverage.head === "failed" ? { ...o, vulnerabilities: { ...v, findings: [] } } : { ...o, vulnerabilities: {
    ...v,
    coverage: { ...v.coverage, head: "incomplete_input" },
    reason: { ...v.reason, head: "output_too_large" },
    findings: []
  } };
}
function shedFromEnd(items, has, strip) {
  const carrying = [];
  for (let i = items.length - 1;i >= 0; i--)
    if (has(items[i]))
      carrying.push(i);
  if (carrying.length === 0)
    return null;
  const chosen = new Set(carrying.slice(0, Math.max(1, Math.ceil(carrying.length / 4))));
  return items.map((t, i) => chosen.has(i) ? strip(t) : t);
}
function fitBudget(output, sealer, budget = DEFAULT_BUDGET) {
  const shed = [];
  const mark = (s) => {
    if (!shed.includes(s))
      shed.push(s);
  };
  let o = { ...output, secrets: { ...output.secrets, findings: output.secrets.findings.map((f) => {
    if (f.evidence === undefined)
      return f;
    const capped = capEvidence(f.evidence, f);
    return capped === f.evidence ? f : { ...f, evidence: capped };
  }) } };
  const steps = [
    { repeat: true, run: () => {
      const next = shedFromEnd(o.secrets.findings, (f) => f.evidence?.lines !== undefined, (f) => ({ ...f, evidence: {
        value: f.evidence.value,
        valueTruncated: f.evidence.valueTruncated,
        omitted: "too_large"
      } }));
      if (next === null)
        return false;
      o = { ...o, secrets: { ...o.secrets, findings: next } };
      mark("evidence_lines");
      return true;
    } },
    { repeat: true, run: () => {
      const next = shedFromEnd(o.secrets.findings, (f) => f.evidence !== undefined, withoutEvidence);
      if (next === null)
        return false;
      o = { ...o, secrets: { ...o.secrets, findings: next } };
      mark("evidence_values");
      return true;
    } },
    { repeat: true, run: () => {
      const next = shedFromEnd(o.vulnerabilities.findings, (f) => f.usage !== undefined, withoutUsage);
      if (next === null)
        return false;
      o = { ...o, vulnerabilities: { ...o.vulnerabilities, findings: next } };
      mark("usage");
      return true;
    } },
    { repeat: false, run: () => {
      if (!Array.isArray(o.inventory))
        return false;
      o = { ...o, inventory: "omitted" };
      mark("inventory");
      return true;
    } },
    { repeat: false, run: () => {
      const first = findingsWeight(o, "secrets") >= findingsWeight(o, "vulnerabilities") ? "secrets" : "vulnerabilities";
      o = dropFindings(o, first);
      mark(first);
      return true;
    } },
    { repeat: false, run: () => {
      const second = shed.includes("secrets") ? "vulnerabilities" : "secrets";
      o = dropFindings(o, second);
      mark(second);
      return true;
    } },
    { repeat: false, run: () => {
      o = { ...o, vulnerabilities: { ...o.vulnerabilities, manifests: [] } };
      mark("manifests");
      return true;
    } }
  ];
  let next = 0;
  for (;; ) {
    const parsed = ScanOutput.safeParse(o);
    if (!parsed.success) {
      const where = [...new Set(parsed.error.issues.map((x) => x.path.join(".")))].join(", ");
      throw new Error(`the scan output does not validate (${where})`);
    }
    const json = JSON.stringify(o);
    const chunks = encodeWithin(json, budget, sealer);
    if (chunks !== null)
      return { output: o, json, chunks, shed };
    let applied = false;
    while (!applied && next < steps.length) {
      const step = steps[next];
      if (step === undefined)
        break;
      applied = step.run();
      if (!applied || !step.repeat)
        next++;
    }
    if (!applied)
      throw new Error("the scan output does not fit the transport budget even after shedding");
  }
}

// apps/github-scan-action/src/tools.ts
var import_node_crypto3 = require("node:crypto");
var import_node_fs4 = require("node:fs");
var import_node_zlib2 = require("node:zlib");
var PLATFORMS = ["linux-x64", "linux-arm64", "darwin-x64", "darwin-arm64"];
var HEX64 = /^[0-9a-f]{64}$/;
var VERSION = /^\d+\.\d+\.\d+$/;
function fail(what) {
  throw new TypeError(`tools.json: ${what}`);
}
function httpsUrl(v, what) {
  if (typeof v !== "string" || !v.startsWith("https://"))
    fail(`${what} must be an https URL`);
  return v;
}
function spec(raw, what) {
  if (raw === null || typeof raw !== "object")
    fail(`${what} is missing`);
  const r = raw;
  if (typeof r.version !== "string" || !VERSION.test(r.version))
    fail(`${what}.version must be x.y.z`);
  if (r.assets === null || typeof r.assets !== "object")
    fail(`${what}.assets is missing`);
  const assets = {};
  for (const [key, value] of Object.entries(r.assets)) {
    if (!PLATFORMS.includes(key))
      fail(`${what}.assets.${key} is not a known platform`);
    const a = value;
    if (a === null || typeof a !== "object")
      fail(`${what}.assets.${key} is not an object`);
    const url = httpsUrl(a.url, `${what}.assets.${key}.url`);
    if (typeof a.sha256 !== "string" || !HEX64.test(a.sha256))
      fail(`${what}.assets.${key}.sha256 must be 64 hex characters`);
    if (a.archive !== "tar.gz" && a.archive !== "binary")
      fail(`${what}.assets.${key}.archive must be tar.gz or binary`);
    if (a.archive === "tar.gz" && (typeof a.member !== "string" || a.member.length === 0)) {
      fail(`${what}.assets.${key}.member names the file to take from the archive`);
    }
    assets[key] = {
      url,
      sha256: a.sha256,
      archive: a.archive,
      ...typeof a.member === "string" ? { member: a.member } : {}
    };
  }
  return { version: r.version, assets };
}
function parseToolsManifest(raw) {
  if (raw === null || typeof raw !== "object")
    fail("not an object");
  const r = raw;
  const gitleaks = spec(r.gitleaks, "gitleaks");
  const dc = r.gitleaks.defaultConfig;
  if (dc === undefined || dc === null || typeof dc !== "object")
    fail("gitleaks.defaultConfig is missing");
  const dcUrl = httpsUrl(dc.url, "gitleaks.defaultConfig.url");
  if (typeof dc.sha256 !== "string" || !HEX64.test(dc.sha256))
    fail("gitleaks.defaultConfig.sha256 must be 64 hex characters");
  return {
    gitleaks: { ...gitleaks, defaultConfig: { url: dcUrl, sha256: dc.sha256 } },
    osvScanner: spec(r.osvScanner, "osvScanner")
  };
}
function platformKey(platform = process.platform, arch = process.arch) {
  const key = `${platform}-${arch}`;
  return PLATFORMS.includes(key) ? key : null;
}
function sha256Hex(bytes) {
  return import_node_crypto3.createHash("sha256").update(bytes).digest("hex");
}
function extractTarGzMember(archive, member) {
  let tar;
  try {
    tar = import_node_zlib2.gunzipSync(archive);
  } catch {
    return null;
  }
  const want = member.replace(/^\.\//, "");
  let off = 0;
  let longName = null;
  while (off + 512 <= tar.length) {
    const header = tar.subarray(off, off + 512);
    if (header.every((b) => b === 0))
      break;
    const field = (start, len) => {
      const raw = header.subarray(start, start + len);
      const nul = raw.indexOf(0);
      return raw.subarray(0, nul === -1 ? len : nul).toString("utf8");
    };
    const sizeText = field(124, 12).trim();
    const size = Number.parseInt(sizeText.length === 0 ? "0" : sizeText, 8);
    if (!Number.isFinite(size) || size < 0)
      return null;
    const type = field(156, 1);
    const prefix = header.subarray(257, 263).toString("latin1").startsWith("ustar") ? field(345, 155) : "";
    const base = field(0, 100);
    const name = (longName ?? (prefix.length > 0 ? `${prefix}/${base}` : base)).replace(/^\.\//, "");
    const dataStart = off + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tar.length)
      return null;
    if (type === "L") {
      longName = tar.subarray(dataStart, dataEnd).toString("utf8").replace(/\0+$/, "");
    } else {
      longName = null;
      if ((type === "0" || type === "" || type === "\x00") && name === want) {
        return Buffer.from(tar.subarray(dataStart, dataEnd));
      }
    }
    off = dataStart + Math.ceil(size / 512) * 512;
  }
  return null;
}
async function installTool(o) {
  let bytes;
  try {
    const res = await o.fetchImpl(o.asset.url, { redirect: "follow", signal: AbortSignal.timeout(o.timeoutMs ?? 180000) });
    if (!res.ok)
      return { ok: false, why: `download answered HTTP ${res.status}` };
    bytes = new Uint8Array(await res.arrayBuffer());
  } catch (err) {
    return { ok: false, why: `download failed: ${err instanceof Error ? err.message : String(err)}` };
  }
  const digest = sha256Hex(bytes);
  if (digest !== o.asset.sha256)
    return { ok: false, why: `sha256 mismatch (got ${digest})` };
  let binary;
  if (o.asset.archive === "tar.gz") {
    const m = extractTarGzMember(bytes, o.asset.member ?? "");
    if (m === null)
      return { ok: false, why: `the archive holds no ${o.asset.member ?? "binary"}` };
    binary = m;
  } else {
    binary = bytes;
  }
  try {
    import_node_fs4.writeFileSync(o.destPath, binary, { mode: 493 });
    import_node_fs4.chmodSync(o.destPath, 493);
  } catch (err) {
    return { ok: false, why: `cannot write the binary: ${String(err)}` };
  }
  return { ok: true };
}

// apps/github-scan-action/src/types.ts
var COMPLETE = { coverage: "complete", reason: "none" };

// apps/github-scan-action/src/scanner.ts
var MAX_TREE_FILES = 1e5;
var MAX_TREE_BYTES = 2 * 1024 * 1024 * 1024;
function safeJoin(root, repoPath) {
  const segments = repoPath.split("/");
  if (segments.some((s) => s === "" || s === "." || s === ".." || s.includes("\x00")))
    return null;
  const full = import_node_path2.resolve(root, ...segments);
  return full.startsWith(root.endsWith(import_node_path2.sep) ? root : root + import_node_path2.sep) ? full : null;
}
function isRegularBlob(e) {
  return e.type === "blob" && (e.mode === "100644" || e.mode === "100755");
}
function realpathOr(p) {
  try {
    return import_node_fs5.realpathSync(p);
  } catch {
    return p;
  }
}

class Scan {
  input;
  deps;
  work;
  repoDir;
  git;
  gitEnvVars;
  baseEnv;
  gitleaks = null;
  osv = null;
  emptyOsvConfig = "";
  evidence;
  constructor(input, deps, work) {
    this.input = input;
    this.deps = deps;
    this.work = work;
    this.repoDir = import_node_path2.join(work, "repo");
    this.gitEnvVars = gitEnv(input.parentEnv, input.auth);
    this.baseEnv = childBaseEnv(input.parentEnv);
    this.git = new Git(deps.runner, this.repoDir, this.gitEnvVars);
    this.evidence = input.aiReview ? new EvidenceCollector : null;
  }
  async installOne(name, asset, preset) {
    if (preset !== undefined)
      return preset;
    if (asset === undefined) {
      this.deps.log(`${name}: no pinned binary for this runner's platform`);
      return null;
    }
    const dest = import_node_path2.join(this.work, "bin", name);
    const r = await installTool({ asset, destPath: dest, fetchImpl: this.deps.fetch });
    if (!r.ok) {
      this.deps.log(`${name}: ${r.why}`);
      return null;
    }
    return dest;
  }
  async installTools() {
    import_node_fs5.mkdirSync(import_node_path2.join(this.work, "bin"), { recursive: true, mode: 448 });
    const platform = platformKey();
    const { tools, toolPaths } = this.input;
    const [g, o] = await Promise.all([
      this.installOne("gitleaks", platform === null ? undefined : tools.gitleaks.assets[platform], toolPaths?.gitleaks),
      this.installOne("osv-scanner", platform === null ? undefined : tools.osvScanner.assets[platform], toolPaths?.osvScanner)
    ]);
    this.gitleaks = g;
    this.osv = o;
    this.emptyOsvConfig = import_node_path2.join(this.work, "osv-scanner-empty.toml");
    import_node_fs5.writeFileSync(this.emptyOsvConfig, "", { mode: 384 });
  }
  async fetchAndPlan() {
    const t = this.input.target;
    import_node_fs5.mkdirSync(this.repoDir, { recursive: true, mode: 448 });
    if (!await this.git.init(this.input.remoteUrl))
      return null;
    switch (t.kind) {
      case "pull_request": {
        const compared = await this.deps.compare(t.baseSha, t.headSha);
        let ok = await this.git.fetch([`+refs/pull/${t.prNumber}/head:refs/jutsu/pr-head`, `+${t.baseSha}:refs/jutsu/base-tip`]);
        if (!ok || await this.git.commit("refs/jutsu/pr-head") !== t.headSha) {
          ok = await this.git.fetch([`+${t.headSha}:refs/jutsu/head`, `+${t.baseSha}:refs/jutsu/base-tip`]) || await this.git.fetch([`+${t.headSha}:refs/jutsu/head`]);
        }
        if (!ok || await this.git.commit(t.headSha) !== t.headSha)
          return null;
        let mergeBase = null;
        if (compared !== null && await this.git.commit(compared.mergeBase) === compared.mergeBase) {
          mergeBase = compared.mergeBase;
        } else if (await this.git.commit(t.baseSha) !== null) {
          mergeBase = await this.git.mergeBase(t.baseSha, t.headSha);
        }
        return planScan(t, { mergeBase, beforeAvailable: false, workflowTouched: false });
      }
      case "push": {
        if (t.before === ZERO_SHA) {
          if (!await this.git.fetch([`+${t.after}:refs/jutsu/head`]) || await this.git.commit(t.after) !== t.after)
            return null;
          return planScan(t, { mergeBase: null, beforeAvailable: false, workflowTouched: false });
        }
        const both = await this.git.fetch([`+${t.after}:refs/jutsu/head`, `+${t.before}:refs/jutsu/base`]);
        if (!both && !await this.git.fetch([`+${t.after}:refs/jutsu/head`]))
          return null;
        if (await this.git.commit(t.after) !== t.after)
          return null;
        const beforeAvailable = await this.git.commit(t.before) === t.before;
        const workflowTouched = beforeAvailable ? await this.git.touched(t.before, t.after, CALLER_WORKFLOW_PATH) ?? true : true;
        return planScan(t, { mergeBase: null, beforeAvailable, workflowTouched });
      }
      case "workflow_dispatch": {
        if (!await this.git.fetch([`+${t.sha}:refs/jutsu/head`]) || await this.git.commit(t.sha) !== t.sha)
          return null;
        return planScan(t, { mergeBase: null, beforeAvailable: false, workflowTouched: false });
      }
    }
  }
  async runGitleaks(args, reportPath, env) {
    const r = await this.deps.runner.run(this.gitleaks, args, {
      env,
      cwd: this.work,
      stdout: "ignore",
      timeoutMs: (GITLEAKS_TIMEOUT_S + 60) * 1000
    });
    let text = null;
    try {
      text = import_node_fs5.readFileSync(reportPath, "utf8");
    } catch {
      text = null;
    } finally {
      import_node_fs5.rmSync(reportPath, { force: true });
    }
    const items = text === null ? null : parseGitleaksReport(text);
    if (r.timedOut)
      return { coverage: incomplete("tool_timeout"), items: items ?? [] };
    if (r.code === 0) {
      return items === null ? { coverage: failed("upstream_error"), items: [] } : { coverage: COMPLETE, items };
    }
    const ownTimeout = r.code === 1 && r.elapsedMs >= GITLEAKS_TIMEOUT_S * 1000 - 5000;
    return { coverage: ownTimeout ? incomplete("tool_timeout") : failed("upstream_error"), items: items ?? [] };
  }
  async repairPaths(items) {
    const byCommit = new Map;
    for (const i of items) {
      const list = byCommit.get(i.commit) ?? [];
      list.push(i);
      byCommit.set(i.commit, list);
    }
    const out = [];
    for (const [commit, list] of byCommit) {
      const candidates = new Set;
      for (const i of list) {
        candidates.add(i.file);
        if (i.file.startsWith("b/"))
          candidates.add(i.file.slice(2));
      }
      const entries = /^[0-9a-f]{40}$/.test(commit) ? await this.git.lsTree(commit, [...candidates]) : null;
      const present = new Set((entries ?? []).map((e) => e.path));
      const blobs = new Map((entries ?? []).filter(isRegularBlob).map((e) => [e.path, e.oid]));
      for (const i of list) {
        const fixed = entries !== null && !present.has(i.file) && i.file.startsWith("b/") && present.has(i.file.slice(2)) ? i.file.slice(2) : i.file;
        out.push({ ...i, file: fixed, oid: blobs.get(fixed) ?? null });
      }
    }
    return out;
  }
  async inHeadTree(items, headBlobs) {
    const oids = [...new Set(items.map((i) => headBlobs.get(i.file)).filter((o) => o !== undefined))];
    if (oids.length === 0)
      return items.map(() => false);
    const fetched = await this.git.prefetch(oids);
    const sizes = fetched ? await this.git.sizes(oids) : null;
    const readable = oids.filter((o) => (sizes?.get(o) ?? Infinity) <= LIMITS.maxLockfileBytes);
    const blobs = sizes === null ? null : await this.git.readBlobs(readable);
    return items.map((i) => {
      const oid = headBlobs.get(i.file);
      if (oid === undefined)
        return false;
      const content = blobs?.get(oid);
      if (content === undefined)
        return true;
      return content.indexOf(i.value, 0, "utf8") !== -1;
    });
  }
  async scanRange(plan, headBlobs) {
    const range = plan.range;
    if (range === null)
      return { coverage: COMPLETE, commits: [], findings: [] };
    const count = await this.git.countRange(range.from, range.to);
    if (count === null)
      return { coverage: failed("fetch_failed"), commits: [], findings: [] };
    const over = count > LIMITS.maxCommits;
    const commits = await this.git.revList(range.from, range.to, over ? LIMITS.maxCommits : null);
    if (commits === null)
      return { coverage: failed("fetch_failed"), commits: [], findings: [] };
    this.deps.log(`Range ${range.from.slice(0, 12)}..${range.to.slice(0, 12)}: ${count} commit${count === 1 ? "" : "s"}` + (over ? `, over the cap of ${LIMITS.maxCommits}: the newest ${LIMITS.maxCommits} are scanned` : ""));
    let coverage = over ? incomplete("too_many_commits") : COMPLETE;
    if (count === 0)
      return { coverage, commits: [], findings: [] };
    if (this.gitleaks === null)
      return { coverage: worse(coverage, failed("fetch_failed")), commits, findings: [] };
    const reportPath = import_node_path2.join(this.work, "gitleaks-range.json");
    const run = await this.runGitleaks(gitleaksGitArgs({
      repoDir: this.repoDir,
      configPath: this.input.gitleaksConfigPath,
      reportPath,
      range,
      maxCount: over ? LIMITS.maxCommits : null
    }), reportPath, this.gitEnvVars);
    coverage = worse(coverage, run.coverage);
    const items = await this.repairPaths(run.items);
    const present = await this.inHeadTree(items, headBlobs);
    const findings = [];
    const evidence = [];
    items.forEach((i, n) => {
      const f = toSecretFinding({
        ruleId: i.ruleId,
        path: i.file,
        startLine: i.startLine,
        endLine: i.endLine,
        commit: i.commit,
        value: i.value
      }, present[n] ?? true);
      if (f.ok) {
        findings.push(f.finding);
        evidence.push({ finding: f.finding, value: i.value, oid: i.oid });
      } else {
        coverage = worse(coverage, incomplete(f.reason));
      }
    });
    if (this.evidence !== null && evidence.length > 0)
      await this.evidence.addFromBlobs(evidence, this.git);
    return { coverage, commits, findings };
  }
  async scanTree(plan, headTree) {
    if (this.gitleaks === null)
      return { coverage: failed("fetch_failed"), findings: [] };
    const files = headTree.filter(isRegularBlob);
    if (files.length > MAX_TREE_FILES) {
      this.deps.log(`Tree: ${files.length} files, over the cap of ${MAX_TREE_FILES}; not scanned`);
      return { coverage: incomplete("fetch_failed"), findings: [] };
    }
    const source = import_node_path2.join(this.work, "tree");
    const root = import_node_path2.join(source, "r");
    import_node_fs5.mkdirSync(root, { recursive: true, mode: 448 });
    try {
      if (!await this.git.prefetch(files.map((f) => f.oid)))
        return { coverage: failed("fetch_failed"), findings: [] };
      const sizes = await this.git.sizes(files.map((f) => f.oid));
      if (sizes === null)
        return { coverage: failed("fetch_failed"), findings: [] };
      const total = files.reduce((n, f) => n + (sizes.get(f.oid) ?? 0), 0);
      if (total > MAX_TREE_BYTES) {
        this.deps.log(`Tree: ${total} bytes, over the cap of ${MAX_TREE_BYTES}; not scanned`);
        return { coverage: incomplete("fetch_failed"), findings: [] };
      }
      let coverage = COMPLETE;
      const items = [];
      for (const f of files) {
        const dest = safeJoin(root, f.path);
        if (dest === null) {
          coverage = worse(coverage, incomplete("upstream_error"));
          continue;
        }
        items.push({ oid: f.oid, dest, size: sizes.get(f.oid) ?? 0 });
      }
      if (!await this.git.writeBlobs(items))
        return { coverage: failed("fetch_failed"), findings: [] };
      this.deps.log(`Tree: ${items.length} files`);
      const reportPath = import_node_path2.join(this.work, "gitleaks-tree.json");
      const run = await this.runGitleaks(gitleaksDirArgs({ source: "tree", configPath: this.input.gitleaksConfigPath, reportPath }), reportPath, this.baseEnv);
      coverage = worse(coverage, run.coverage);
      const prefixes = ["tree/r", `${source}/r`, `${realpathOr(source)}/r`];
      const findings = [];
      const evidence = [];
      for (const i of run.items) {
        const path = treeRelativePath(i.file, prefixes);
        if (path === null) {
          coverage = worse(coverage, incomplete("upstream_error"));
          continue;
        }
        const f = toSecretFinding({
          ruleId: i.ruleId,
          path,
          startLine: i.startLine,
          endLine: i.endLine,
          commit: plan.head,
          value: i.value
        }, true);
        if (f.ok) {
          findings.push(f.finding);
          evidence.push({ finding: f.finding, value: i.value, file: safeJoin(root, path) });
        } else {
          coverage = worse(coverage, incomplete(f.reason));
        }
      }
      this.evidence?.addFromFiles(evidence);
      return { coverage, findings };
    } finally {
      import_node_fs5.rmSync(source, { recursive: true, force: true });
    }
  }
  async runOsv(lockfiles, allPackages, outputPath) {
    const r = await this.deps.runner.run(this.osv, osvArgs({
      lockfiles,
      configPath: this.emptyOsvConfig,
      outputPath,
      allPackages
    }), { env: this.baseEnv, cwd: this.work, stdout: "ignore", timeoutMs: OSV_TIMEOUT_S * 1000 });
    let text = null;
    try {
      text = import_node_fs5.readFileSync(outputPath, "utf8");
    } catch {
      text = null;
    } finally {
      import_node_fs5.rmSync(outputPath, { force: true });
    }
    return { code: r.code, timedOut: r.timedOut, text };
  }
  async scanSide(side, entries, allPackages) {
    const result = { coverage: COMPLETE, manifests: new Map, vulns: [], inventory: [], lockfiles: new Map };
    const lockfiles = entries.filter((e) => isRegularBlob(e) && isLockfile(e.path)).sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
    const reportable = [];
    for (const e of lockfiles) {
      if (ManifestCoverage.safeParse({ side, path: e.path, status: "scanned" }).success) {
        reportable.push(e);
      } else {
        const tooLong = Buffer.byteLength(e.path, "utf8") > LIMITS.maxPathBytes;
        result.coverage = worse(result.coverage, incomplete(tooLong ? "output_too_large" : "upstream_error"));
      }
    }
    if (reportable.length > LIMITS.maxLockfiles)
      result.coverage = worse(result.coverage, incomplete("too_many_lockfiles"));
    const selected = reportable.slice(0, LIMITS.maxLockfiles);
    if (selected.length === 0)
      return result;
    if (!await this.git.prefetch(selected.map((e) => e.oid))) {
      result.coverage = worse(result.coverage, failed("fetch_failed"));
      return result;
    }
    const sizes = await this.git.sizes(selected.map((e) => e.oid));
    if (sizes === null) {
      result.coverage = worse(result.coverage, failed("fetch_failed"));
      return result;
    }
    const root = import_node_path2.join(this.work, "deps", side);
    import_node_fs5.mkdirSync(root, { recursive: true, mode: 448 });
    const toWrite = [];
    for (const e of selected) {
      const size = sizes.get(e.oid);
      const dest = safeJoin(root, e.path);
      if (size === undefined || dest === null) {
        result.coverage = worse(result.coverage, failed("fetch_failed"));
        continue;
      }
      if (size > LIMITS.maxLockfileBytes) {
        result.manifests.set(e.path, "too_large");
        result.coverage = worse(result.coverage, incomplete("lockfile_too_large"));
        continue;
      }
      toWrite.push({ oid: e.oid, dest, size, path: e.path });
    }
    if (toWrite.length === 0)
      return result;
    if (!await this.git.writeBlobs(toWrite)) {
      result.coverage = worse(result.coverage, failed("fetch_failed"));
      return result;
    }
    for (const w of toWrite)
      result.lockfiles.set(w.path, w.dest);
    if (this.osv === null) {
      result.coverage = worse(result.coverage, failed("fetch_failed"));
      return result;
    }
    const roots = [root, realpathOr(root)];
    const byDest = new Map(toWrite.map((w) => [w.dest, w.path]));
    const absorb = (text) => {
      const sources = parseOsvJson(text);
      if (sources === null)
        return false;
      for (const s of sources) {
        const path = sideRelativePath(s.path, roots) ?? byDest.get(s.path) ?? null;
        if (path === null)
          continue;
        for (const p of s.packages) {
          for (const [gi, g] of p.advisoryGroups.entries()) {
            const advisoryIds = advisoryIdsOf(g);
            const candidate = {
              advisoryIds,
              ecosystem: p.ecosystem,
              package: p.name,
              version: p.version,
              manifestPath: path,
              introduced: false
            };
            if (advisoryIds.length === 0 || !VulnFinding.safeParse(candidate).success) {
              result.coverage = worse(result.coverage, incomplete("parse_error"));
              continue;
            }
            result.vulns.push({
              advisoryIds,
              ecosystem: p.ecosystem,
              package: p.name,
              version: p.version,
              manifestPath: path,
              maxSeverity: p.groupSeverities[gi] ?? -1
            });
          }
          const row = { ecosystem: p.ecosystem, package: p.name, version: p.version, manifestPath: path };
          if (InventoryRow.safeParse(row).success)
            result.inventory.push(row);
        }
      }
      return true;
    };
    const outputPath = import_node_path2.join(this.work, `osv-${side}.json`);
    const all = await this.runOsv(toWrite.map((w) => w.dest), allPackages, outputPath);
    if (all.code === OSV_EXIT.clean || all.code === OSV_EXIT.vulnerable) {
      if (all.text !== null && absorb(all.text)) {
        for (const w of toWrite)
          result.manifests.set(w.path, "scanned");
        return result;
      }
      result.coverage = worse(result.coverage, failed("upstream_error"));
      return result;
    }
    if (all.code === OSV_EXIT.noPackages) {
      for (const w of toWrite)
        result.manifests.set(w.path, "scanned");
      return result;
    }
    if (all.code === OSV_EXIT.apiFailed) {
      result.coverage = worse(result.coverage, failed("osv_unreachable"));
      return result;
    }
    if (all.timedOut) {
      result.coverage = worse(result.coverage, incomplete("tool_timeout"));
      return result;
    }
    for (const w of toWrite) {
      const one = await this.runOsv([w.dest], allPackages, outputPath);
      if (one.code === OSV_EXIT.clean || one.code === OSV_EXIT.vulnerable) {
        if (one.text !== null && absorb(one.text))
          result.manifests.set(w.path, "scanned");
        else
          result.coverage = worse(result.coverage, failed("upstream_error"));
      } else if (one.code === OSV_EXIT.noPackages) {
        result.manifests.set(w.path, "scanned");
      } else if (one.code === OSV_EXIT.apiFailed) {
        result.coverage = worse(result.coverage, failed("osv_unreachable"));
        return result;
      } else if (one.timedOut) {
        result.coverage = worse(result.coverage, incomplete("tool_timeout"));
        return result;
      } else {
        result.manifests.set(w.path, "parse_error");
      }
    }
    return result;
  }
  lockfileUsage(head, findings) {
    const graphs = new Map;
    const usage = new Map;
    for (const f of findings) {
      let graph = graphs.get(f.manifestPath);
      if (graph === undefined) {
        const dest = head.lockfiles.get(f.manifestPath);
        try {
          graph = dest === undefined ? null : lockGraph(f.manifestPath, import_node_fs5.readFileSync(dest, "utf8"));
        } catch {
          graph = null;
        }
        graphs.set(f.manifestPath, graph);
      }
      let u;
      try {
        u = usageOf(graph, f.package, f.version);
      } catch {
        u = UNKNOWN_USAGE;
      }
      usage.set(usageKey(f), u);
    }
    return usage;
  }
  async scanDependencies(plan, headTree) {
    const queriedAt = this.deps.now().toISOString();
    const head = await this.scanSide("head", headTree, plan.inventory);
    let base = null;
    let baseCoverage = plan.baseUnavailable ? "incomplete" : "none";
    if (plan.base !== null) {
      const baseTree = await this.git.lsTree(plan.base);
      if (baseTree === null) {
        baseCoverage = "incomplete";
      } else {
        base = await this.scanSide("base", baseTree, false);
        baseCoverage = base.coverage.coverage === "complete" ? "complete" : "incomplete";
      }
    }
    let headCoverage = head.coverage;
    for (const [path, status] of head.manifests) {
      if (status === "parse_error" && base?.manifests.get(path) !== "parse_error") {
        headCoverage = worse(headCoverage, incomplete("parse_error"));
      }
    }
    if (base !== null) {
      for (const [path, status] of base.manifests) {
        if (status === "parse_error" && head.manifests.get(path) === "scanned")
          baseCoverage = "incomplete";
      }
    }
    const findings = markIntroduced(head.vulns, baseCoverage === "complete" && base !== null ? base.vulns : null);
    const manifests = [
      ...[...head.manifests].map(([path, status]) => ({ side: "head", path, status })),
      ...[...base?.manifests ?? []].map(([path, status]) => ({ side: "base", path, status }))
    ];
    const inventory = plan.inventory ? headCoverage.coverage === "complete" ? head.inventory : "omitted" : undefined;
    const usage = this.input.aiReview ? this.lockfileUsage(head, findings) : undefined;
    return {
      head: headCoverage,
      base: baseCoverage,
      manifests,
      findings,
      inventory,
      queriedAt,
      severity: severityIndex(head.vulns),
      usage
    };
  }
  async run() {
    const { tools } = this.input;
    this.deps.log(this.input.aiReview ? "AI review: on. Each secret finding's value and the lines around it, and how each vulnerable " + "dependency is pulled in, are added to the encrypted report for Jutsu AI to judge." : "AI review: off. The report carries identifiers only: no secret values and no source lines.");
    await this.installTools();
    const plan = await this.fetchAndPlan();
    if (plan === null) {
      this.deps.log("The commits under review could not be fetched");
      const hasBase = this.input.target.kind === "pull_request" || this.input.target.kind === "push" && this.input.target.before !== ZERO_SHA;
      return this.finish(null, {
        commits: [],
        treeScanned: false,
        secrets: { ...failed("fetch_failed"), version: tools.gitleaks.version, findings: [] },
        vulnerabilities: {
          head: failed("fetch_failed"),
          base: hasBase ? "incomplete" : "none",
          manifests: [],
          version: tools.osvScanner.version,
          queriedAt: this.deps.now().toISOString(),
          findings: []
        },
        ...this.input.target.kind === "pull_request" ? {} : { inventory: "omitted" }
      });
    }
    const headTree = await this.git.lsTree(plan.head);
    if (headTree === null) {
      return this.finish(plan, {
        commits: [],
        treeScanned: false,
        secrets: { ...failed("fetch_failed"), version: tools.gitleaks.version, findings: [] },
        vulnerabilities: {
          head: failed("fetch_failed"),
          base: plan.base !== null || plan.baseUnavailable ? "incomplete" : "none",
          manifests: [],
          version: tools.osvScanner.version,
          queriedAt: this.deps.now().toISOString(),
          findings: []
        },
        ...plan.inventory ? { inventory: "omitted" } : {}
      });
    }
    const headBlobs = new Map(headTree.filter(isRegularBlob).map((e) => [e.path, e.oid]));
    let secretsCoverage = COMPLETE;
    if (plan.rangeUnavailable)
      secretsCoverage = plan.treeScan ? incomplete("fetch_failed") : failed("fetch_failed");
    const range = await this.scanRange(plan, headBlobs);
    secretsCoverage = worse(secretsCoverage, range.coverage);
    let treeFindings = [];
    if (plan.treeScan) {
      const tree = await this.scanTree(plan, headTree);
      secretsCoverage = worse(secretsCoverage, tree.coverage);
      treeFindings = tree.findings;
    }
    const secrets = [...range.findings, ...treeFindings];
    this.deps.log(`Secrets: ${secrets.length} finding${secrets.length === 1 ? "" : "s"}, coverage ${secretsCoverage.coverage}` + (secretsCoverage.reason === "none" ? "" : ` (${secretsCoverage.reason})`));
    const deps = await this.scanDependencies(plan, headTree);
    this.deps.log(`Dependencies: ${deps.findings.length} finding${deps.findings.length === 1 ? "" : "s"}, ` + `head ${deps.head.coverage}${deps.head.reason === "none" ? "" : ` (${deps.head.reason})`}, base ${deps.base}`);
    return this.finish(plan, {
      commits: range.commits,
      treeScanned: plan.treeScan,
      secrets: {
        ...secretsCoverage,
        version: tools.gitleaks.version,
        findings: secrets,
        ...this.evidence === null ? {} : { evidence: this.evidence.index }
      },
      vulnerabilities: {
        head: deps.head,
        base: deps.base,
        manifests: deps.manifests,
        version: tools.osvScanner.version,
        queriedAt: deps.queriedAt,
        findings: deps.findings,
        severity: deps.severity,
        ...deps.usage === undefined ? {} : { usage: deps.usage }
      },
      ...deps.inventory === undefined ? {} : { inventory: deps.inventory }
    });
  }
  finish(plan, parts) {
    const fitted = fitBudget(buildScanOutput(parts), this.deps.sealer, this.deps.budget);
    if (fitted.shed.length > 0)
      this.deps.log(`Output over budget; shed: ${fitted.shed.join(", ")}`);
    return { ...fitted, plan };
  }
}
async function runScan(input, deps) {
  import_node_fs5.mkdirSync(input.workRoot, { recursive: true });
  const work = import_node_fs5.mkdtempSync(import_node_path2.join(input.workRoot, "jutsu-scan-"));
  import_node_fs5.chmodSync(work, 448);
  try {
    return await new Scan(input, deps, work).run();
  } finally {
    import_node_fs5.rmSync(work, { recursive: true, force: true });
  }
}
function describeCoverage(c) {
  return c.reason === "none" ? c.coverage : `${c.coverage} (${c.reason})`;
}
function githubCompare(o) {
  return async (base, head) => {
    try {
      const url = `${o.apiUrl.replace(/\/+$/, "")}/repos/${o.repository}/compare/${base}...${head}?per_page=1`;
      const res = await o.fetchImpl(url, {
        headers: {
          Authorization: `Bearer ${o.token}`,
          Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": "jutsu-security-scan"
        },
        signal: AbortSignal.timeout(60000)
      });
      if (!res.ok)
        return null;
      const body = await res.json();
      const mergeBase = body.merge_base_commit?.sha;
      if (typeof mergeBase !== "string" || !/^[0-9a-f]{40}$/.test(mergeBase))
        return null;
      return { mergeBase, totalCommits: typeof body.total_commits === "number" ? body.total_commits : -1 };
    } catch {
      return null;
    }
  };
}

// apps/github-scan-action/src/scanJob.ts
var REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
function readAiReview(raw) {
  const v = (raw ?? "").trim().toLowerCase();
  return v === "" || v === "true";
}
var DECIMAL = /^[1-9]\d{0,19}$/;
async function scanJob(env, io = {}) {
  const log = io.log ?? ((line) => {
    process.stdout.write(`${line}
`);
  });
  let event = null;
  try {
    event = JSON.parse(import_node_fs6.readFileSync(env.GITHUB_EVENT_PATH ?? "", "utf8"));
  } catch {
    event = null;
  }
  const target = readTarget(env.GITHUB_EVENT_NAME, event, env);
  if (target.kind === "unsupported") {
    log(`Jutsu Security: nothing to scan: ${target.why}.`);
    return 0;
  }
  const outputFile = env.GITHUB_OUTPUT;
  if (outputFile === undefined || outputFile.length === 0) {
    log("Jutsu Security: GITHUB_OUTPUT is not set, so the scan has nowhere to put its result.");
    return 1;
  }
  const repository = env.GITHUB_REPOSITORY ?? "";
  if (!REPOSITORY.test(repository)) {
    log("Jutsu Security: GITHUB_REPOSITORY is not <owner>/<repository>.");
    return 1;
  }
  const reportKey = parseReportPublicKey(env.INPUT_ENCRYPT_TO);
  if (reportKey === null) {
    log("Jutsu Security: the encrypt_to input is missing or is not a 32-byte base64 public key. " + "Use the workflow file from the Jutsu console unchanged; nothing was scanned.");
    return 1;
  }
  const run = { repositoryId: env.GITHUB_REPOSITORY_ID ?? "", runId: env.GITHUB_RUN_ID ?? "" };
  if (!DECIMAL.test(run.repositoryId) || !DECIMAL.test(run.runId)) {
    log("Jutsu Security: GITHUB_REPOSITORY_ID or GITHUB_RUN_ID is not set; nothing was scanned.");
    return 1;
  }
  const aad = sealAad(run);
  const root = io.actionRoot ?? import_node_path3.resolve(import_node_path3.dirname(process.argv[1] ?? "."), "..");
  const tools = parseToolsManifest(JSON.parse(import_node_fs6.readFileSync(import_node_path3.join(root, "tools.json"), "utf8")));
  const server = (env.GITHUB_SERVER_URL ?? "https://github.com").replace(/\/+$/, "");
  const token = env.INPUT_TOKEN ?? "";
  if (token.length > 0) {
    log(`::add-mask::${basicAuthValue(token).slice("basic ".length)}`);
  }
  const fetchImpl = io.fetch ?? fetch;
  const scanned = await runScan({
    target,
    remoteUrl: io.remoteUrl ?? `${server}/${repository}`,
    auth: token.length > 0 ? { serverUrl: server, token } : null,
    workRoot: env.RUNNER_TEMP ?? import_node_os.tmpdir(),
    gitleaksConfigPath: import_node_path3.join(root, "gitleaks.toml"),
    tools,
    ...io.toolPaths === undefined ? {} : { toolPaths: io.toolPaths },
    parentEnv: env,
    aiReview: readAiReview(env.INPUT_AI_REVIEW)
  }, {
    runner: io.runner ?? nodeRunner,
    fetch: fetchImpl,
    compare: io.compare ?? githubCompare({ apiUrl: env.GITHUB_API_URL ?? "https://api.github.com", repository, token, fetchImpl }),
    now: () => new Date,
    log,
    sealer: (gzipped) => seal(gzipped, reportKey, aad)
  });
  import_node_fs6.appendFileSync(outputFile, scanned.chunks.map((c, i) => `report_${i}=${c}
`).join(""));
  const o = scanned.output;
  log(`Jutsu Security: secrets ${describeCoverage(o.secrets)}, ${o.secrets.findings.length} finding(s); ` + `dependencies ${describeCoverage({ coverage: o.vulnerabilities.coverage.head, reason: o.vulnerabilities.reason.head })}, ` + `${o.vulnerabilities.findings.length} finding(s). The result is encrypted to Jutsu's key (${reportKey.kid}) ` + "before it leaves this job; the report job forwards it without reading it.");
  return 0;
}

// apps/github-scan-action/src/scan.ts
scanJob(process.env).then((code) => {
  process.exitCode = code;
}, (err) => {
  process.stdout.write(`Jutsu Security: the scan failed: ${err instanceof Error ? err.message : String(err)}
`);
  process.exitCode = 1;
});

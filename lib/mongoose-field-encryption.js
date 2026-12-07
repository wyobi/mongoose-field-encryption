"use strict";

const crypto = require("crypto");
const algorithm = "aes-256-cbc";
const deprecatedAlgorithm = "aes-256-ctr";
const encryptedFieldNamePrefix = "__enc_";
const encryptedFieldDataSuffix = "_d";

const encryptAes256Ctr = function (text, secret) {
  const cipher = crypto.createCipher(deprecatedAlgorithm, secret);
  let crypted = cipher.update(text, "utf8", "hex");
  crypted += cipher.final("hex");
  return crypted;
};

const decryptAes256Ctr = function (encryptedHex, secret) {
  const decipher = crypto.createDecipher(deprecatedAlgorithm, secret);
  let dec = decipher.update(encryptedHex, "hex", "utf8");
  dec += decipher.final("utf8");
  return dec;
};

const encrypt = function (clearText, secret, saltGenerator) {
  const iv = saltGeneratorWrapper(saltGenerator(secret));
  const cipher = crypto.createCipheriv(algorithm, secret, iv);
  const encrypted = cipher.update(clearText);
  const finalBuffer = Buffer.concat([encrypted, cipher.final()]);
  const encryptedHex = iv.toString("hex") + ":" + finalBuffer.toString("hex");
  return encryptedHex;
};

const saltGeneratorWrapper = (iv) => {
  if (iv instanceof Buffer) {
    if (iv.length !== 16) {
      throw new Error("Invalid salt provided, please ensure that the salt is a Buffer of length 16");
    }
    return iv;
  }

  if (typeof iv === "string" || iv instanceof String) {
    if (iv.length !== 16) {
      throw new Error("Invalid salt, please ensure that the salt is a string of length 16");
    }
    return Buffer.from(iv);
  }

  throw new Error("Invalid salt, please ensure that the salt is either a string or a Buffer of length 16");
};

const defaultSaltGenerator = (secret) => crypto.randomBytes(16);

/**
 * Decryption has a default fallback for the deprecated algorithm
 *
 * @param {*} encryptedHex
 * @param {*} secret
 */
const decrypt = function (encryptedHex, secret, decryptOptions = {}) {
  try {
    const encryptedArray = encryptedHex.split(":");

    // maintain backwards compatibility - warn about deprecated algorithm
    if (encryptedArray.length === 1) {
      console.warn('[mongoose-field-encryption] Decrypting data encrypted with deprecated aes-256-ctr algorithm. Re-save the document to upgrade to aes-256-cbc.');
      return decryptAes256Ctr(encryptedArray[0], secret);
    }

    const iv = Buffer.from(encryptedArray[0], "hex");
    const encrypted = Buffer.from(encryptedArray[1], "hex");
    const decipher = crypto.createDecipheriv(algorithm, secret, iv);
    const decrypted = decipher.update(encrypted);
    const clearText = Buffer.concat([decrypted, decipher.final()]).toString();
    return clearText;
  } catch (err) {
    if (decryptOptions.notifyDecryptFails) {
      throw err;
    }
  }
  return "";
};

const fieldEncryption = function (schema, options) {
  if (!options || !options.secret) {
    throw new Error("missing required secret");
  }

  const useAes256Ctr = options.useAes256Ctr || false;
  const fieldsToEncrypt = options.fields || [];

  const _secret = typeof options.secret === "function" ? options.secret : () => options.secret;

  const _hash = (secret) => crypto.createHash("sha256").update(secret).digest("hex").substring(0, 32);

  const secret = useAes256Ctr ? _secret : () => _hash(_secret());
  const encryptionStrategy = useAes256Ctr ? encryptAes256Ctr : encrypt;
  const saltGenerator = options.saltGenerator ? options.saltGenerator : defaultSaltGenerator;

  // Added option for a user to skip null values encryption.
  // The default is true, for the sake of backward compitability, where user already encrypts null.
  const encryptNull = options.encryptNull !== undefined ? options.encryptNull : true;

  // Added option for a user to get an exception if decrypt fails.
  // Maintained default behaviour that mongoose-field-encryption notifies decrypt failures.
  const notifyDecryptFails = options.notifyDecryptFails !== undefined ? options.notifyDecryptFails : true;

  // add marker fields to schema
  for (const field of fieldsToEncrypt) {
    const encryptedFieldName = encryptedFieldNamePrefix + field;
    const encryptedFieldData = encryptedFieldName + encryptedFieldDataSuffix;
    const schemaField = {};

    schemaField[encryptedFieldName] = { type: Boolean };
    schemaField[encryptedFieldData] = { type: String };
    schema.add(schemaField);
  }

  //
  // local methods
  //

  // for mongoose 4/5 compatibility
  const defaultNext = function defaultNext(err) {
    if (err) {
      throw err;
    }
  };

  function getCompatitibleNextFunc(next) {
    if (typeof next !== "function") {
      return defaultNext;
    }
    return next;
  }

  function getCompatibleData(next, data) {
    // in mongoose5, 'data' field is undefined
    if (!data) {
      return next;
    }
    return data;
  }

  // A value that could not be decrypted (wrong key) is kept aside, never visible, so that a save which
  // did not touch the field writes the stored ciphertext back instead of erasing it.
  function rememberUndecryptable(obj, field, value, data) {
    if (!Object.prototype.hasOwnProperty.call(obj, "__undecryptable")) {
      Object.defineProperty(obj, "__undecryptable", { value: {}, enumerable: false, configurable: true, writable: true });
    }
    obj.__undecryptable[field] = { value: value, data: data };
  }

  // Left alone since the failed load: still undefined, or the empty object a nested path reads as
  function untouched(value) {
    if (typeof value === "undefined") {
      return true;
    }
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      return false;
    }
    const plain = (typeof value.toObject === "function" ? value.toObject() : value) || {};
    return Object.keys(plain).every((key) => typeof plain[key] === "undefined");
  }

  function restoreUndecryptable(obj, field) {
    const kept = obj.__undecryptable && obj.__undecryptable[field];
    if (!kept) {
      return false;
    }
    if (!untouched(obj[field])) {
      // A new value, or an explicit clear (null or ''), replaces the stored one
      delete obj.__undecryptable[field];
      return false;
    }
    const encryptedFieldName = encryptedFieldNamePrefix + field;
    obj[field] = kept.value;
    if (kept.data) {
      obj[encryptedFieldName + encryptedFieldDataSuffix] = kept.data;
    }
    obj[encryptedFieldName] = true;
    kept.restored = true;
    return true;
  }

  function encryptFields(obj, fields, secret) {
    for (const field of fields) {
      const encryptedFieldName = encryptedFieldNamePrefix + field;
      const encryptedFieldData = encryptedFieldName + encryptedFieldDataSuffix;
      if (restoreUndecryptable(obj, field)) {
        continue;
      }
      const fieldValue = obj[field];

      if (!obj[encryptedFieldName] && typeof fieldValue !== "undefined") {
        if (fieldValue === null && encryptNull === false) {
          // protect null value field, and do not try to encrypt it
          continue;
        }
        if (typeof fieldValue === "string") {
          // handle strings separately to maintain searchability
          const value = encryptionStrategy(fieldValue, secret, saltGenerator);
          obj[field] = value;
        } else {
          const value = encryptionStrategy(JSON.stringify(fieldValue), secret, saltGenerator);
          obj[field] = undefined;
          obj[encryptedFieldData] = value;
        }

        obj[encryptedFieldName] = true;
      }
    }
  }

  function decryptFields(obj, fields, secret) {
    for (const field of fields) {
      const encryptedFieldName = encryptedFieldNamePrefix + field;
      const encryptedFieldData = encryptedFieldName + encryptedFieldDataSuffix;

      if (obj[encryptedFieldName]) {
        try {
          if (obj[encryptedFieldData]) {
            const encryptedValue = obj[encryptedFieldData];

            obj[field] = JSON.parse(decrypt(encryptedValue, secret));
            obj[encryptedFieldName] = false;
            obj[encryptedFieldData] = "";
          } else {
            // If the field has been marked to not be retrieved, it'll be undefined
            if (obj[field]) {
              // handle strings separately to maintain searchability
              const encryptedValue = obj[field];
              obj[field] = decrypt(encryptedValue, secret, { notifyDecryptFails: notifyDecryptFails });
              obj[encryptedFieldName] = false;
            }
          }
        } catch (decryptErr) {
          // Gracefully handle decryption failures (e.g. wrong encryption key from cross-client import).
          // Clear encryption markers and field value so the document remains usable without crashing the query;
          // the stored value is kept aside and written back by a save that leaves the field alone.
          rememberUndecryptable(obj, field, obj[field], obj[encryptedFieldData]);
          obj[field] = undefined;
          obj[encryptedFieldName] = false;
          if (obj[encryptedFieldData]) {
            obj[encryptedFieldData] = undefined;
          }
          console.warn('[mongoose-field-encryption] Decryption failed for field "' + field + '": ' + decryptErr.message + '. It reads as empty; the stored value is kept until a new value or an explicit clear replaces it.');
        }
      }
    }
  }

  function updateHook(_next) {
    const next = getCompatitibleNextFunc(_next);
    for (const field of fieldsToEncrypt) {
      const encryptedFieldName = encryptedFieldNamePrefix + field;
      this._update.$set = this._update.$set || {};
      const plainTextValue = this._update.$set[field] || this._update[field];
      const encryptedFieldValue = this._update.$set[encryptedFieldName] || this._update[encryptedFieldName];

      if (!encryptedFieldValue && plainTextValue) {
        const updateObj = {};
        if (typeof plainTextValue === "string" || plainTextValue instanceof String) {
          const encryptedData = encryptionStrategy(plainTextValue, secret(), saltGenerator);

          updateObj[field] = encryptedData;
          updateObj[encryptedFieldName] = true;
        } else {
          const encryptedFieldData = encryptedFieldName + encryptedFieldDataSuffix;

          updateObj[field] = undefined;
          updateObj[encryptedFieldData] = encryptionStrategy(JSON.stringify(plainTextValue), secret(), saltGenerator);
          updateObj[encryptedFieldName] = true;
        }
        this.updateOne({}, Object.keys(this._update.$set).length > 0 ? { $set: updateObj } : updateObj);
      }
    }

    next();
  }

  //
  // static methods
  //

  schema.methods.stripEncryptionFieldMarkers = function () {
    for (const field of fieldsToEncrypt) {
      const encryptedFieldName = encryptedFieldNamePrefix + field;
      const encryptedFieldData = encryptedFieldName + encryptedFieldDataSuffix;

      this.set(encryptedFieldName, undefined);
      this.set(encryptedFieldData, undefined);
    }
  };

  // The fields whose stored value could not be decrypted when this document was loaded
  schema.methods.undecryptableFields = function () {
    return Object.keys(this.__undecryptable || {});
  };

  schema.methods.decryptFieldsSync = function () {
    decryptFields(this, fieldsToEncrypt, secret());
  };

  schema.methods.encryptFieldsSync = function () {
    encryptFields(this, fieldsToEncrypt, secret());
  };

  //
  // hooks
  //

  schema.post("init", function (_next, _data) {
    const next = getCompatitibleNextFunc(_next);
    const data = getCompatibleData(_next, _data);
    try {
      decryptFields(data, fieldsToEncrypt, secret());
      next();
    } catch (err) {
      next(err);
    }
  });

  schema.pre("save", function (_next) {
    const next = getCompatitibleNextFunc(_next);

    try {
      encryptFields(this, fieldsToEncrypt, secret());
      next();
    } catch (err) {
      next(err);
    }
  });

  // After a save that wrote an undecryptable value back, the document reads as it did before the save
  schema.post("save", function () {
    const kept = this.__undecryptable || {};
    for (const field of Object.keys(kept)) {
      if (kept[field].restored) {
        const encryptedFieldName = encryptedFieldNamePrefix + field;
        this[field] = undefined;
        this[encryptedFieldName] = false;
        if (kept[field].data) {
          this[encryptedFieldName + encryptedFieldDataSuffix] = undefined;
        }
        kept[field].restored = false;
      }
    }
  });

  schema.pre("insertMany", function (_next, docs) {
    const next = getCompatitibleNextFunc(_next);

    try {
      for (let doc of docs) {
        encryptFields(doc, fieldsToEncrypt, secret());
      }

      next();
    } catch (err) {
      next(err);
    }
  });

  schema.pre("findOneAndUpdate", updateHook);

  // schema.pre("update", updateHook);
  schema.pre("updateOne", updateHook);
};

module.exports.fieldEncryption = fieldEncryption;
module.exports.encrypt = encrypt;
module.exports.decrypt = decrypt;
module.exports.encryptAes256Ctr = encryptAes256Ctr;

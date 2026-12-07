const assert = require("assert");
const mongoose = require("mongoose");
const fieldEncryptionPlugin = require("../lib/mongoose-field-encryption").fieldEncryption;

const uri = process.env.URI || "mongodb://127.0.0.1:27017/mongoose-field-encryption-test";

// A value encrypted with another key (a moved database, a changed seed) cannot be decrypted. Before, any
// save of that document erased it; now a save that leaves the field alone writes the ciphertext back.
describe("a value that cannot be decrypted", function () {
  this.timeout(10000);
  let conn, Writer, Reader;

  before(async function () {
    conn = await mongoose.createConnection(uri).asPromise();
    const make = (secret, name) => {
      const schema = new mongoose.Schema({ name: String, password: String, settings: { nested: String } }, { collection: "undecryptable" });
      schema.plugin(fieldEncryptionPlugin, { fields: ["password", "settings"], secret: secret, saltGenerator: () => "1234567890123456" });
      return conn.model(name, schema);
    };
    Writer = make("right-key", "Writer");
    Reader = make("wrong-key", "Reader");
    await Writer.deleteMany({});
  });

  after(async function () {
    await Writer.deleteMany({});
    await conn.close();
  });

  it("reads as empty, names the field, and a save that leaves it alone keeps the stored value", async function () {
    const written = await new Writer({ name: "a", password: "secret", settings: { nested: "x" } }).save();
    const raw = await Writer.collection.findOne({ _id: written._id });

    const doc = await Reader.findById(written._id);
    assert.strictEqual(doc.password, undefined);
    assert.deepStrictEqual(doc.undecryptableFields().sort(), ["password", "settings"]);
    doc.name = "renamed";
    await doc.save();
    assert.strictEqual(doc.password, undefined, "the document still reads as before the save");

    const after = await Writer.collection.findOne({ _id: written._id });
    assert.strictEqual(after.name, "renamed");
    assert.strictEqual(after.password, raw.password);
    assert.strictEqual(after.__enc_password, true);
    assert.strictEqual(after.__enc_settings_d, raw.__enc_settings_d);
    assert.strictEqual((await Writer.findById(written._id)).password, "secret");
  });

  it("a new value or an explicit clear replaces it", async function () {
    const written = await new Writer({ name: "b", password: "secret" }).save();
    const doc = await Reader.findById(written._id);
    doc.password = "new";
    await doc.save();
    assert.strictEqual((await Reader.findById(written._id)).password, "new");

    const other = await new Writer({ name: "c", password: "secret" }).save();
    const cleared = await Reader.findById(other._id);
    cleared.password = null;
    await cleared.save();
    const clearedRaw = await Writer.collection.findOne({ _id: other._id });
    assert.ok(clearedRaw.password === null || clearedRaw.password === undefined, "no ciphertext is kept after an explicit clear");
  });

  it("keeps the value of a single nested sub-document's field", async function () {
    const make = (secret, name) => {
      const sub = new mongoose.Schema({ host: String, password: String }, { _id: false });
      sub.plugin(fieldEncryptionPlugin, { fields: ["password"], secret: secret });
      return conn.model(name, new mongoose.Schema({ name: String, settings: sub }, { collection: "undecryptable_nested" }));
    };
    const NestedWriter = make("right-key", "NestedWriter"), NestedReader = make("wrong-key", "NestedReader");
    const written = await new NestedWriter({ name: "n", settings: { host: "h", password: "secret" } }).save();
    const raw = await NestedWriter.collection.findOne({ _id: written._id });
    const doc = await NestedReader.findById(written._id);
    assert.strictEqual(doc.settings.password, undefined);
    doc.name = "renamed";
    await doc.save();
    await doc.save();
    const after = await NestedWriter.collection.findOne({ _id: written._id });
    assert.strictEqual(after.settings.password, raw.settings.password);
    assert.strictEqual((await NestedWriter.findById(written._id)).settings.password, "secret");
    await NestedWriter.deleteMany({});
  });

  it("a document that decrypts has no undecryptable field", async function () {
    const written = await new Writer({ name: "d", password: "secret" }).save();
    assert.deepStrictEqual((await Writer.findById(written._id)).undecryptableFields(), []);
  });
});

/**
 * Minimal RFC 8949 CBOR decoder for WebAuthn attestationObject and COSE keys.
 */
export function decodeCbor(buffer) {
  const bytes = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  let offset = 0;

  function readUint(additional) {
    if (additional < 24) return additional;
    if (additional === 24) {
      const v = bytes.readUInt8(offset);
      offset += 1;
      return v;
    }
    if (additional === 25) {
      const v = bytes.readUInt16BE(offset);
      offset += 2;
      return v;
    }
    if (additional === 26) {
      const v = bytes.readUInt32BE(offset);
      offset += 4;
      return v;
    }
    if (additional === 27) {
      const v = Number(bytes.readBigUInt64BE(offset));
      offset += 8;
      return v;
    }
    throw new Error(`Unsupported CBOR additional info: ${additional}`);
  }

  function readItem() {
    if (offset >= bytes.length) {
      throw new Error("Unexpected end of CBOR input");
    }
    const initial = bytes[offset++];
    const major = initial >> 5;
    const additional = initial & 0x1f;

    switch (major) {
      case 0: // unsigned int
        return readUint(additional);
      case 1: // negative int (-1 - n)
        return -1 - readUint(additional);
      case 2: {
        // byte string
        if (additional === 31) {
          const chunks = [];
          while (bytes[offset] !== 0xff) {
            chunks.push(readItem());
          }
          offset++;
          return Buffer.concat(chunks);
        }
        const len = readUint(additional);
        const slice = bytes.subarray(offset, offset + len);
        offset += len;
        return slice;
      }
      case 3: {
        // UTF-8 text string
        if (additional === 31) {
          let str = "";
          while (bytes[offset] !== 0xff) {
            str += readItem();
          }
          offset++;
          return str;
        }
        const len = readUint(additional);
        const str = bytes.subarray(offset, offset + len).toString("utf8");
        offset += len;
        return str;
      }
      case 4: {
        // array
        const arr = [];
        if (additional === 31) {
          while (bytes[offset] !== 0xff) arr.push(readItem());
          offset++;
          return arr;
        }
        const len = readUint(additional);
        for (let i = 0; i < len; i++) arr.push(readItem());
        return arr;
      }
      case 5: {
        // map (use plain object when keys are strings/ints, or Map)
        const map = new Map();
        if (additional === 31) {
          while (bytes[offset] !== 0xff) {
            const k = readItem();
            const v = readItem();
            map.set(k, v);
          }
          offset++;
          return map;
        }
        const len = readUint(additional);
        for (let i = 0; i < len; i++) {
          const k = readItem();
          const v = readItem();
          map.set(k, v);
        }
        return map;
      }
      case 6: // tag
        readUint(additional);
        return readItem();
      case 7: // simple / float
        if (additional === 20) return false;
        if (additional === 21) return true;
        if (additional === 22) return null;
        if (additional === 23) return undefined;
        if (additional === 25) {
          offset += 2;
          return 0;
        }
        if (additional === 26) {
          const v = bytes.readFloatBE(offset);
          offset += 4;
          return v;
        }
        if (additional === 27) {
          const v = bytes.readDoubleBE(offset);
          offset += 8;
          return v;
        }
        throw new Error(`Unsupported CBOR simple value: ${additional}`);
      default:
        throw new Error(`Unsupported CBOR major type: ${major}`);
    }
  }

  const value = readItem();
  return { value, bytesRead: offset };
}

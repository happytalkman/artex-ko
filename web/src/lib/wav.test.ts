import { describe, expect, it } from "vitest";

import { encodeWav } from "./wav";

describe("encodeWav", () => {
  it("writes the exact layout the server accepts", () => {
    const view = new DataView(encodeWav(new Float32Array([0, 1, -1, 2])));
    const text = (from: number, to: number) =>
      String.fromCharCode(...Array.from({ length: to - from }, (_, i) => view.getUint8(from + i)));
    expect(view.byteLength).toBe(52);
    expect(text(0, 4)).toBe("RIFF");
    expect(text(8, 16)).toBe("WAVEfmt ");
    expect(text(36, 40)).toBe("data");
    expect([
      view.getUint16(20, true),
      view.getUint16(22, true),
      view.getUint32(24, true),
      view.getUint16(34, true),
    ]).toEqual([1, 1, 16_000, 16]);
    expect(view.getUint32(40, true)).toBe(8);
  });

  it("clips samples outside the range instead of wrapping around", () => {
    const view = new DataView(encodeWav(new Float32Array([1, 2, -1, -2])));
    expect([44, 46, 48, 50].map((o) => view.getInt16(o, true))).toEqual([32767, 32767, -32768, -32768]);
  });
});

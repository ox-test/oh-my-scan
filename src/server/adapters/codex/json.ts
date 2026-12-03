const MAX_JSON_DEPTH = 128;
const MAX_JSON_NODES = 100_000;

class StrictJsonParser {
  private index = 0;
  private nodes = 0;

  constructor(private readonly input: string) {}

  parse(): unknown {
    if (this.input.charCodeAt(0) === 0xfeff) {
      throw new Error("invalid JSON");
    }
    const value = this.parseValue(0);
    this.skipWhitespace();
    if (this.index !== this.input.length) {
      throw new Error("trailing JSON content");
    }
    return value;
  }

  private parseValue(depth: number): unknown {
    if (depth > MAX_JSON_DEPTH || ++this.nodes > MAX_JSON_NODES) {
      throw new Error("JSON complexity limit exceeded");
    }
    this.skipWhitespace();
    const character = this.input[this.index];
    if (character === "{") return this.parseObject(depth + 1);
    if (character === "[") return this.parseArray(depth + 1);
    if (character === "\"") return this.parseString();
    if (character === "t" && this.consumeLiteral("true")) return true;
    if (character === "f" && this.consumeLiteral("false")) return false;
    if (character === "n" && this.consumeLiteral("null")) return null;
    return this.parseNumber();
  }

  private parseObject(depth: number): Record<string, unknown> {
    this.index += 1;
    const output: Record<string, unknown> = {};
    const keys = new Set<string>();
    this.skipWhitespace();
    if (this.input[this.index] === "}") {
      this.index += 1;
      return output;
    }
    while (true) {
      this.skipWhitespace();
      if (this.input[this.index] !== "\"") throw new Error("invalid object key");
      const key = this.parseString();
      if (keys.has(key)) throw new Error("duplicate object key");
      keys.add(key);
      this.skipWhitespace();
      if (this.input[this.index] !== ":") throw new Error("missing object separator");
      this.index += 1;
      const value = this.parseValue(depth);
      Object.defineProperty(output, key, { configurable: true, enumerable: true, value, writable: true });
      this.skipWhitespace();
      const delimiter = this.input[this.index];
      if (delimiter === "}") {
        this.index += 1;
        return output;
      }
      if (delimiter !== ",") throw new Error("invalid object delimiter");
      this.index += 1;
    }
  }

  private parseArray(depth: number): unknown[] {
    this.index += 1;
    const output: unknown[] = [];
    this.skipWhitespace();
    if (this.input[this.index] === "]") {
      this.index += 1;
      return output;
    }
    while (true) {
      output.push(this.parseValue(depth));
      this.skipWhitespace();
      const delimiter = this.input[this.index];
      if (delimiter === "]") {
        this.index += 1;
        return output;
      }
      if (delimiter !== ",") throw new Error("invalid array delimiter");
      this.index += 1;
    }
  }

  private parseString(): string {
    const start = this.index;
    this.index += 1;
    let escaped = false;
    while (this.index < this.input.length) {
      const codePoint = this.input.charCodeAt(this.index);
      if (!escaped && codePoint === 0x22) {
        this.index += 1;
        return JSON.parse(this.input.slice(start, this.index)) as string;
      }
      if (!escaped && codePoint < 0x20) throw new Error("invalid string control character");
      if (escaped) escaped = false;
      else if (codePoint === 0x5c) escaped = true;
      this.index += 1;
    }
    throw new Error("unterminated string");
  }

  private parseNumber(): number {
    const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/u.exec(this.input.slice(this.index));
    if (match === null) throw new Error("invalid JSON value");
    this.index += match[0].length;
    const value = Number(match[0]);
    if (!Number.isFinite(value)) throw new Error("non-finite number");
    return value;
  }

  private consumeLiteral(literal: string): boolean {
    if (!this.input.startsWith(literal, this.index)) return false;
    this.index += literal.length;
    return true;
  }

  private skipWhitespace(): void {
    while ([" ", "\n", "\r", "\t"].includes(this.input[this.index] ?? "")) this.index += 1;
  }
}

export function parseStrictJson(input: string): unknown {
  return new StrictJsonParser(input).parse();
}

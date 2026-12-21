declare module "ipaddr.js" {
  interface ParsedAddress {
    range(): string;
  }

  const ipaddr: {
    isValid(input: string): boolean;
    process(input: string): ParsedAddress;
  };

  export default ipaddr;
}

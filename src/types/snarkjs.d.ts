declare module 'snarkjs' {
  export namespace groth16 {
    function fullProve(
      input: any,
      wasmFile: ArrayBuffer,
      zkeyFile: ArrayBuffer
    ): Promise<{
      proof: {
        a: [string, string];
        b: [[string, string], [string, string]];
        c: [string, string];
      };
      publicSignals: string[];
    }>;

    function verify(
      vKey: any,
      publicSignals: string[],
      proof: any
    ): Promise<boolean>;
  }
}

declare module 'poseidon-lite' {
  export function poseidon2(inputs: bigint[]): bigint;
  export function poseidon5(inputs: bigint[]): bigint;
  
  const _default: {
    poseidon2: typeof poseidon2;
    poseidon5: typeof poseidon5;
  };
  export default _default;
}
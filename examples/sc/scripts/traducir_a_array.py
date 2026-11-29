#!/usr/bin/env python3
import sys
import os

BIN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")

def bin_to_rust_array(input_file, output_file=None, var_name="shellcode"):
    if not os.path.isfile(input_file):
        print(f"Error: no existe '{input_file}'")
        sys.exit(1)

    with open(input_file, "rb") as f:
        data = f.read()

    if not data:
        print("Error: el archivo está vacío")
        sys.exit(1)

    lines = []
    lines.append(f"let {var_name}: &[u8] = &[")

    for i in range(0, len(data), 15):
        chunk = data[i:i+15]
        hex_bytes = ", ".join(f"0x{b:02X}" for b in chunk)
        lines.append(f"    {hex_bytes},")

    lines.append("];")

    output = "\n".join(lines)

    if output_file:
        with open(output_file, "w") as f:
            f.write(output + "\n")
        print(f"Generado '{output_file}' ({len(data)} bytes, variable '{var_name}')")
    else:
        print(output)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python bin2rust.py <nombre.bin> [output.rs] [nombre_variable]")
        print(f"Los .bin se buscan en: {os.path.normpath(BIN_DIR)}")
        sys.exit(1)

    bin_name = sys.argv[1]
    if not bin_name.lower().endswith(".bin"):
        bin_name += ".bin"

    input_file = os.path.join(BIN_DIR, bin_name)
    output_file = sys.argv[2] if len(sys.argv) > 2 else None
    var_name = sys.argv[3] if len(sys.argv) > 3 else "shellcode"

    bin_to_rust_array(input_file, output_file, var_name)
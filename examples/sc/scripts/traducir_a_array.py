#!/usr/bin/env python3
import sys
import os
import subprocess

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BIN_DIR = os.path.join(SCRIPT_DIR, "..", "bin")
ASM_DIR = os.path.join(SCRIPT_DIR, "..")

def compile_nasm(asm_name):
    if not asm_name.lower().endswith(".asm"):
        asm_name += ".asm"

    asm_path = os.path.join(ASM_DIR, asm_name)
    if not os.path.isfile(asm_path):
        print(f"Error: no existe '{asm_path}'")
        sys.exit(1)

    if not os.path.isdir(BIN_DIR):
        os.makedirs(BIN_DIR, exist_ok=True)

    bin_name = os.path.splitext(os.path.basename(asm_name))[0] + ".bin"
    bin_path = os.path.join(BIN_DIR, bin_name)

    cmd = ["nasm", "-f", "bin", asm_path, "-o", bin_path]
    print(f"Compilando: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)

    if result.returncode != 0:
        print(f"Error: nasm falló con código {result.returncode}")
        sys.exit(1)

    print(f"Generado '{bin_path}'")
    return bin_path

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
        print("Uso: python bin2rust.py <nombre.asm|nombre.bin> [output.rs] [nombre_variable]")
        print(f"Los .asm se buscan en: {os.path.normpath(ASM_DIR)}")
        print(f"Los .bin se generan/leen en: {os.path.normpath(BIN_DIR)}")
        sys.exit(1)

    target = sys.argv[1]
    output_file = sys.argv[2] if len(sys.argv) > 2 else None
    var_name = sys.argv[3] if len(sys.argv) > 3 else "shellcode"

    if target.lower().endswith(".asm"):
        bin_path = compile_nasm(target)
    else:
        bin_name = target if target.lower().endswith(".bin") else target + ".bin"
        bin_path = os.path.join(BIN_DIR, bin_name)

    bin_to_rust_array(bin_path, output_file, var_name)
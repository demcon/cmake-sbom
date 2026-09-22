# SPDX-FileCopyrightText: 2023-2026 Jochem Rutgers
#
# SPDX-License-Identifier: MIT

@TEST_PREAMBLE@

include(sbom)

enable_language(C)

sbom_generate(SUPPLIER Demcon SUPPLIER_URL https://demcon.com)

# No CPE given: must NOT get an (incorrect) auto-detected host platform CPE, neither for
# this package, nor for the project package, nor for the compiler entry.
sbom_add(PACKAGE foo)
# Explicit CPE given: must be included as-is.
sbom_add(PACKAGE bar CPE "cpe:2.3:a:vendor:bar:1.0:*:*:*:*:*:*:*")

sbom_finalize(NO_VERIFY)

# Regression check: an auto-detected "o" (operating system) CPE must never be injected
# automatically, while an explicitly given package CPE must show up as-is.
# This is appended to the internal verify.cmake script (rather than using a plain
# install(CODE ...) here) because sbom_finalize() adds its own SBOM-writing install rules
# via add_subdirectory(), which - for compatibility with pre-CMP0082 CMake - only run
# *after* any install() rules already present directly in this directory. Appending to
# verify.cmake guarantees this check runs right after the SBOM file is actually written.
file(
	APPEND "${PROJECT_BINARY_DIR}/sbom/verify.cmake"
	"
	file(READ \"\${_sbom}\" _sbom_contents)
	if(_sbom_contents MATCHES \"cpe:2.3:o:\")
		message(FATAL_ERROR \"Unexpected auto-injected OS CPE found in generated SBOM\")
	endif()
	if(NOT _sbom_contents MATCHES \"ExternalRef: SECURITY cpe23Type cpe:2.3:a:vendor:bar:1.0\")
		message(FATAL_ERROR \"Expected explicit CPE ExternalRef for package 'bar' not found in generated SBOM\")
	endif()
	"
)

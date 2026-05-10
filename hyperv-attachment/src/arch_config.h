#pragma once

// ---------------------------------------------------------------------------
// Build-target selection (was: hand-edited "#define _INTELMACHINE" toggle).
//
// The whole hyperv-attachment codebase keys arch-specific code paths off the
// _INTELMACHINE preprocessor symbol.  We keep that contract intact, but flip
// the source of truth: instead of editing this header to switch between Intel
// (VMX/EPT) and AMD (SVM/NPT), the multi-arch build script passes
// HYPER_REV_AMD via the CL environment variable for the AMD configuration
// only.
//
//  Intel build  : neither flag set on cl.exe   -> _INTELMACHINE auto-defined
//  AMD   build  : /D HYPER_REV_AMD on cl.exe   -> _INTELMACHINE NOT defined
//  Manual build : edit no flags, you get Intel (legacy default)
//
// Defining both simultaneously is a hard build error so the AMD/Intel split
// can't drift silently if someone half-converts a configuration.
// ---------------------------------------------------------------------------

#if defined(HYPER_REV_AMD)
#  ifdef _INTELMACHINE
#    error "HYPER_REV_AMD and _INTELMACHINE are both defined; pick one."
#  endif
#elif !defined(_INTELMACHINE)
#  define _INTELMACHINE
#endif

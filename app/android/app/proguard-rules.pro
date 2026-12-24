-keep, includedescriptorclasses class org.rustls.platformverifier.** { *; }
-keep class portamobile.Portamobile { *; }
-keep class portamobile.AndroidCertVerifier { *; }
-keep class portamobile.CertVerificationResult { *; }
-keep interface portamobile.ProofProvider { *; }
-keep interface portamobile.Protector { *; }
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

"""
secret_hunt — المرحلة الجديدة: صيد المفاتيح ونقاط الاتصال بالسيرفرات
====================================================================
Scans EVERY member of an APK (classes*.dex, assets/, res/, resources.arsc,
lib/*.so — not just native libraries like the platform pipeline does)
against the secrets/network rule files, plus a dedicated server-endpoint
inventory and sensitive-file flagging.

Scope honesty (documented, not hidden):
  - Static strings only (ASCII printable runs + UTF-16LE runs). No runtime,
    no network verification: a hit proves PRESENCE of a secret-shaped
    string, not validity — validation/rotation is a human step.
  - Full (unmasked) values exist ONLY in the local JSON report; the
    markdown summary and all console output are masked.
"""

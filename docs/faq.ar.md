<div dir="rtl">

# الأسئلة الشائعة وحل المشاكل

> النسخة الإنجليزية: [faq.md](faq.md)

### الرسالة `could not reach …: certificate verification failed`
الرسالة دي المفروض ما تظهرش كـ error بيوقف الـ scan خلاص. لما الشهادة تبقى مش موثوقة، SafeScope بيطلّع النتيجة `tls.certificate.untrusted` وبيكمّل باقي الفحوصات عادي. ولو لسه ظاهرة، يبقى الـ TLS handshake نفسه هو اللي فشل (شوف السؤال اللي بعده).

### الرسالة `TLS error: … wrong version number`
ده معناه إنك كاتب `https://` على port بيتكلم HTTP عادي، ودي حاجة بتحصل كتير مع سيرفرات الـ development اللي على جهازك. استخدم `http://host:port/` بدلها.

### الرسالة `could not resolve …`
اسم الموقع مش موجود في الـ DNS، أو إنت مش متصل بالنت. راجع الاسم كويس، ومش لازم تكتب `https://` بنفسك، لأن `safescope scan example.com` بيضيفها لوحده.

### الرسالة `timed out after 10s` أو `scan time budget … exceeded`
الموقع بطيء أو بيقطع الاتصال. زوّد `--timeout` (ده لكل request) أو `--max-time` (ده للـ scan كله). الموقع العام بتاعنا ثابت على 6 ثواني لكل request و 25 ثانية لكل scan، وده ما ينفعش يتغيّر.

### الرسالة `429 too many scans` على الموقع
النسخة العامة بتسمح بـ 10 scans في الدقيقة لكل IP. استنى دقيقة، أو شغّل SafeScope على جهازك من غير أي حد:

```bash
pip install safescope-scanner
safescope scan example.com
```

### الرسالة `403 target not allowed` على الموقع
النسخة العامة بترفض أي هدف بيترجم لعنوان داخلي أو local، وبترفض أي port غير 80 و 443 و 8080 و 8443. ده علشان محدش يستخدمها يفحص شبكات داخلية. لو عايز تفحص حاجات زي دي، شغّل الـ CLI على شبكتك إنت، وده مسموح وطبيعي.

### الرسالة `only http:// and https:// targets are supported` أو `not a valid host name`
SafeScope بيفحص مواقع ويب بس. اكتب لينك زي `https://example.com/path` أو اسم الموقع لوحده. وأي لينك جواه username أو password بيترفض، علشان بيانات الدخول ما تظهرش في التقارير أبدًا.

### فحص مكتوب عليه `skipped`
ده معناه إن الاختبار ما قدرش يشتغل، فـ SafeScope مش بيدّعي نتيجة لا بالنجاح ولا بالفشل. أشهر حالة هي `tls.protocol.legacy_untested`: الـ OpenSSL اللي على جهازك رافض يجرّب TLS 1.0 و 1.1، فمقدرناش نعرف السيرفر بيدعمهم ولا لأ.

### هل درجة A+ دليل إن موقعي آمن؟
لأ. دي معناها إن الفحوصات السلبية (passive) كلها نجحت بس. التفاصيل في [security-model.md](security-model.md#what-safescope-does-not-promise).

### إزاي أفحص كذا موقع مرة واحدة؟
افحصهم كلهم وطلّع النتيجة في ملف JSON واحد:

```bash
safescope scan a.com b.com --targets-file sites.txt --concurrency 4 -f json -o all.json
```

وبعدها اعرضها كتقرير سهل القراية:

```bash
safescope report all.json -f markdown
```

### إزاي أعرض النتايج في GitHub code scanning؟
طلّع ملف SARIF وارفعه بالـ action الرسمي بتاع GitHub:

```yaml
permissions:
  security-events: write
steps:
  - run: pip install safescope-scanner
  - run: safescope scan https://staging.example.com -f sarif -o safescope.sarif
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: safescope.sarif
```

نتايج SafeScope بتبقى عن لينك مش عن ملف كود، فمكان التنبيه هيظهر على اللينك اللي اتفحص.

### الـ PowerShell رافض يشغّل `.venv\Scripts\activate`
شغّل الأمر ده مرة واحدة بس:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

</div>

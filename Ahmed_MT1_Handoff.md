# أحمد — Student 3: Detection → Backend (MT-1)
من طرف Backend: API جاهز محليًا. لم يتم ربط Detector الفعلي بعد. اقرأ backend_integration_contract.md وdetection_payload_examples.json وOpenAPI.

- GET /service/device-profiles، Authorization: Bearer <DETECTION_SERVICE_TOKEN> (تستلمه من عمر بشكل خاص). النتيجة array، كل عنصر: company_id رقم، device_id معرف خارجي نص فريد، device_type، publish_interval_seconds، max_extra_events_per_window، provisioning_status. استخدم الأجهزة Ready فقط. لا تستنتج الشركة من الاسم.
- MQTT: dis/companies/{company_id}/monitoring/traffic. طابق company_id من مسار MQTT مع الملف الموثوق للجهاز. JSON المراقبة 8 حقول ثابتة: device_id, window_start, window_end, message_count, message_rate, avg_interval, std_interval, unauthorized_attempts. UTC نافذة 10 ثوان. لا تضف company_id إلى JSON. لا تستخدم الموضوع القديم بالتوازي.
- POST /detection-results، Authorization Bearer token، Content-Type application/json، X-Company-ID رقم من سياق الرصد المتحقق منه. جسم 14 حقلًا بالضبط بحسب الأمثلة. أرسل كل نافذة حتى LOW، ML-only detected_attacks=[] عند عدم وجود قواعد. لا تعيد عملية حساب الخطورة في Backend.
- LOW 0–24, MEDIUM 25–49, HIGH 50–74, CRITICAL 75–100. الدرجة min(100,50×flooding + 60×unauthorized_access + 30×ml_anomaly). نحتفظ بالقيمة الأصلية.
- 201 stored, 200 identical duplicate (same IDs, duplicate=true), 409 conflicting same device window. 401/403/404/409/422 للمراجعة دون إعادة عمياء، 503 غير جاهز. مهلة 10s، أعد المحاولة عند network/500/502/503/504 بتأخير 5–60 ثانية. سجل queue دائم قبل الإرسال، احذف عند 200/201 فقط؛ لا تخزن secrets. Backend لا يصدر أي أمر عزل منك؛ لا تنفذ أوامر.
- التجربة: جهازان من A وB في نفس النافذة، نتيجة طبيعية، ML-only، عالية وحرجة، duplicate، conflict وwrong-company. تأكد أن التجهيز Ready من عون أولًا.
- base_url محلي http://127.0.0.1:8000 على نفس الجهاز فقط. عند الربط عبر أجهزة مختلفة نضبط عنوان HTTPS الصحيح مع التحقق من الشهادة، لا تفتح endpoint عمومي غير محمي.

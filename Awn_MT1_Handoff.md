# عون — Student 2: MQTT + Provisioning + Controller (MT-1)
مسارات Backend جاهزة محليًا؛ لا يوجد اختبار تنفيذ Mosquitto حقيقي مع خدمتك بعد. اقرأ backend_integration_contract.md وOpenAPI.

## التجهيز والرصد
استلم Provisioning Bearer token مستقل من عمر. GET /service/device-profiles يعيد المصفوفة المتفق عليها. جهز أجهزة Pending بحسابات MQTT منفصلة + ACL على مساحة الشركة. POST /service/devices/{external_device_id}/provisioning-result جسم {"company_id":42,"provisioning_status":"Ready"} أو Failed، فقط بعد تنفيذ التجهيز. لا تعيد تفعيل جهاز معزول بسبب المزامنة.
الموضوعان: dis/companies/{company_id}/devices/{device_id}/telemetry وdis/companies/{company_id}/monitoring/traffic. QoS 1 non-retained للمراقبة. Collector فقط ينشر الرصد، ثمانية حقول ثابتة، نافذة 10 ثوان UTC. رسالة صفر نافذة عندما الجمع يعمل؛ ميّز تعطل الجمع. لا تستخدم الموضوعات القديمة بالتوازي. لا تغير الفواصل أو thresholds إلا حسب العقد. لا network isolation.
خصائص الأجهزة (النوع، الفاصل، الإضافي، حد flooding): temperature 5/0/20، humidity 7/0/20، motion 4/0/30، door_lock 10/1/20، camera 10/2/30.

## Controller (REST من Backend، MQTT داخلي للتنفيذ)
استلم Controller Bearer token منفصل وcontroller_public.pem فقط؛ لا تستخدم Provisioning token لأوامر التنفيذ. تحقق من بصمة المفتاح العام واحتفظ به pinned. لا Private Key عندك.
1. GET /service/controller/actions -> array أو [] بقيم action_id, incident_id, company_id, device_id (external String), action_type Quarantine/Recovery, risk_level الأصلي, approved_by, approved_at, command_token.
2. تحقق من JWS RS256 بالمفتاح العام، iss=dis-backend, aud=dis-controller, exp, iat, jti، تطابق كل حقل ونوعه. TTL الحالي 120 ثانية. قبل تنفيذ MQTT، GET /response-actions/{action_id}/approval بهوية Controller، تطابق الثمانية حقول + approved=true؛ تحقق مجددًا من صلاحية التوقيع/الوقت. رفض التعارض أو انتهاء الصلاحية. لا تنفذ من مجرد وصول الرسالة.
3. Ledger دائم action_id: سجل بدء العملية قبل تنفيذها، نتيجة موثقة بعد التحقق، لا تعيد التنفيذ عند تكرار الأمر. إذا حصل انقطاع أثناء التنفيذ راجع حالة broker بدل إعادة تنفيذ عمياء. احتفظ بنتائج لم تصل للـBackend وأعد إرسالها.
4. نفذ Mosquitto Dynamic Security وتحقق من الصلاحيات وعدم تأثر الشركة الأخرى. نتيجة مسار POST /response-actions/{action_id}/quarantine-result أو /recovery-result، body {"action_status":"Success","verification_status":"Verified","details":"Verified in simulation"}. Failed execution => Pending verification؛ Success+Pending ليس نجاحًا مؤكدًا؛ Success+Failed يعني تعذر التحقق. 200 إقرار، تكرار مطابق آمن، 409 conflict/unauthorized. تكملة Success/Pending إلى Success/Verified أو Failed متاحة. لا ترسل نجاحًا لو لم تثبت العملية.
5. عزل HIGH وCRITICAL يحتاج موافقة صريحة، والاستعادة موافقة مستقلة. أخرى خطيرة مانعة تمنع recovery. لا تنتظر MQTT control topic قديم؛ العقد يعتمد REST بين الخدمتين.

base_url 127.0.0.1:8000 same machine only أو HTTPS موثوق قابل للوصول. المسارات وجدول التحقق جاهزان. Backend لا ينفذ إجراءات Mosquitto بنفسه.

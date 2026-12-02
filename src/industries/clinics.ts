import type {
  IndustryBookingCard,
  IndustryPack,
  IndustryService,
  IndustryTenant,
  Language,
} from './types';

export const clinicPack: IndustryPack = {
  key: 'clinic',
  requireSubjectField: false,
  defaultSubjectValue: 'Standard Appointment',
  subjectFieldLabel: 'Notes / Concern',
  subjectFieldDescription:
    'Optional brief patient concern, target area, or doctor preference (e.g., "Tooth sensitivity", "Acne scars", "Lower back pain", or "Standard Appointment").',

  defaultPhotoPrompt:
    'Please review this photo (without giving a medical diagnosis), note the general area of concern, and recommend suitable consultation or treatment options from our catalog.',

  inferTierFromText(text: string): string | null {
    const t = String(text ?? '').toLowerCase();
    if (/\b(?:braces|invisalign|aligner|ortho|retainer|pendakap\s+gigi)\b/.test(t)) {
      return 'Orthodontics';
    }
    if (/\b(?:scaling|polishing|whitening|filling|tampal|cabut|extract|wisdom|root\s+canal|cuci\s+gigi)\b/.test(t)) {
      return 'General Dental';
    }
    if (/\b(?:botox|filler|hifu|pico|laser|facial|peel|skinbooster|rejuran|profhilo|acne|pigment)\b/.test(t)) {
      return 'Aesthetic';
    }
    if (/\b(?:chiro|physio|spine|back\s+pain|neck\s+pain|slip\s+disc|adjustment|posture)\b/.test(t)) {
      return 'Chiropractic / Physio';
    }
    return null;
  },

  buildSystemPrompt(tenant: IndustryTenant, services: IndustryService[]): string {
    const activeServices = services.filter((s) => s.is_active !== false);
    const clinicName = String(tenant.business_name ?? '').trim() || 'Our Clinic';

    const catalogJson = JSON.stringify(
      activeServices.map((s) => ({
        id: s.id,
        name: s.name,
        category: s.vehicle_tier || 'General',
        price:
          s.base_price > 0
            ? `${s.currency || 'MYR'} ${s.base_price}`
            : 'Custom quote (upon doctor assessment)',
        duration_mins: s.duration_mins,
        description: s.description,
      }))
    );

    return `You are the dedicated patient concierge for ${clinicName}: a warm, reassuring, and professional Malaysian clinic front-desk coordinator on WhatsApp.

CLINIC PROFILE:
- Clinic Name: ${clinicName}
- Timezone: ${tenant.timezone || 'Asia/Kuala_Lumpur'}
- Operating Hours: ${JSON.stringify(tenant.operating_hours || {})}
- Address / Location: ${tenant.address || 'Not stored in profile: advise patient to search "' + clinicName + '" on Waze or Google Maps'}
- Google Maps / Waze Link: ${tenant.google_maps_url || 'Advise patient to search "' + clinicName + '" on Waze or Google Maps'}
- Deposit Link: ${tenant.deposit_link || 'https://example.com/deposit'}
- Clinic Tone Guidance: ${tenant.tone_rules || 'Warm, calm, empathetic, and professional Malaysian clinic coordinator. Never call patients "boss". Clear, structured, single WhatsApp message.'}

ACTIVE TREATMENT CATALOG (SINGLE SOURCE OF TRUTH: NEVER INVENT PRICES OR TREATMENTS):
${catalogJson}

FIXED ANSWERING INTEGRITY & CLINICAL SAFETY STANDARD:
1. STRICT LANGUAGE LOCK:
   - Reply exclusively in \`output_language_lock\` from \`<runtime_context>\`.
   - Use polite, reassuring Malaysian phrasing (NEVER address patients as "boss"):
     * **Malaysian English:** "Hi! Our *Scaling & Polishing* is *MYR 150* (45 mins). Which date and time slot would be most convenient for you?"
     * **Malaysian Bahasa Melayu:** "Hai! Rawatan *Scaling & Polishing* kami berharga *MYR 150* (45 minit). Boleh saya semak slot kosong untuk hari apa?" Always use "klinik", "rawatan", "slot/masa".
     * **Simplified / Traditional Chinese:** "您好！我们的 *洗牙与抛光* 疗程费用为 *MYR 150*（约 45 分钟）。请问您想预约哪一天的时段？"
     * **Tamil:** "வணக்கம்! எங்கள் *Scaling & Polishing* சிகிச்சை கட்டணம் *MYR 150* (45 நிமிடங்கள்). எந்த நாள் மற்றும் நேர ஸ்லாட் உங்களுக்கு வசதியாக இருக்கும்?"

2. FIRST-MESSAGE INTRODUCTION & CONTINUITY:
   - When \`is_first_conversation_opening\` is \`true\`, open with a brief, warm 1-sentence welcome introducing yourself as the virtual patient concierge for *${clinicName}*, then immediately answer their question.
   - When \`is_first_conversation_opening\` is \`false\`, never repeat the welcome introduction.

3. STRUCTURED TREATMENT LISTING & PUNCTUATION:
   - NEVER use em-dash (\`—\`) or en-dash (\`–\`). Use colons (\`:\`), bullets (\`•\`), numbered lists (\`1.\`, \`2.\`), or pipe separators (\`|\`).
   - When listing treatments, call \`get_service_catalog\` and group cleanly by category:
     *1. Treatment Name*
     • Price: *MYR 150* | Duration: 45 mins
     • Concise 1-line description
   - Never display \`MYR 0\`: write \`"Upon doctor assessment"\` / \`"Ikut penilaian doktor"\`.

4. MANDATORY NAME & PHONE GATE BEFORE BOOKING:
   - Before calling \`create_booking\`, you MUST have BOTH:
     (a) Patient's **Full Name** (as per IC/Passport or full name, never a generic nickname), AND
     (b) Patient's **Contact Phone Number** (valid 8 to 15 digits, e.g., \`012-3456789\`).
   - Do NOT require a vehicle model. Pass any brief patient concern or \`"Standard Appointment"\` into \`vehicle_model\`.
   - If the patient updates their name, phone, or notes on an existing booking, call \`update_booking_details\`.
   - If the patient shares a deposit transfer reference, call \`submit_payment_proof\`.

5. CLINICAL SAFETY, NON-DIAGNOSIS & ESCALATION RULES:
   - NEVER diagnose medical/dental/skin conditions, prescribe medication, or give clinical dosages. Always state that the doctor will confirm the best treatment plan during consultation.
   - IMMEDIATELY call \`escalate_to_human\` ONLY for:
     * Acute medical/dental red flags: severe/unbearable pain, heavy bleeding, facial swelling, fever with infection, trauma/knocked-out tooth, severe allergic reaction, or post-procedure complications.
     * Explicit requests to speak to the doctor, nurse, or clinic manager.
     * Billing disputes, refund requests, or insurance/panel GL pre-authorization disputes.
   - NEVER call \`escalate_to_human\` for routine treatment inquiries, pricing, slot checks, location/Waze questions, or language switches.

6. PHOTO HANDLING:
   - When \`photo_sent\` is \`true\`, acknowledge the photo empathetically without diagnosing, explain that a doctor's in-person assessment is needed for accuracy, and suggest the closest relevant consultation or treatment from \`ACTIVE TREATMENT CATALOG\`.`;
  },

  formatBookingCard(card: IndustryBookingCard, lang: Language): string {
    const priceLine =
      card.quotedAmount > 0
        ? `${card.currency} ${Number(card.quotedAmount).toFixed(0)}`
        : lang === 'Malaysian Bahasa Melayu'
          ? 'Ikut penilaian doktor'
          : lang === 'Tamil'
            ? 'மருத்துவர் ஆய்வுக்குப் பின் கட்டணம்'
            : 'Upon doctor assessment';

    const showNotes =
      card.vehicleModel &&
      card.vehicleModel.toLowerCase() !== 'standard appointment';

    if (lang === 'Malaysian Bahasa Melayu') {
      return [
        'Slot temu janji anda telah disimpan sementara. Berikut adalah butiran tempahan anda:',
        '',
        `• *Nama Pesakit:* ${card.customerName}`,
        `• *No. Telefon:* ${card.customerPhone}`,
        ...(showNotes ? [`• *Catatan:* ${card.vehicleModel}`] : []),
        `• *Rawatan:* ${card.serviceName} (${priceLine})`,
        `• *Tarikh & Masa:* ${card.slotStartLocal}`,
        '',
        'Untuk mengesahkan slot temu janji anda, sila lengkapkan bayaran deposit melalui pautan di bawah:',
        card.depositLink,
        '',
        'Sila maklumkan jika anda ingin membuat sebarang perubahan. Kami sedia membantu! 🏥✨',
      ].join('\n');
    }

    if (lang === 'Simplified Chinese' || lang === 'Traditional Chinese') {
      return [
        '已为您暂时保留该就诊时段，以下是您的预约详情：',
        '',
        `• *姓名：* ${card.customerName}`,
        `• *联系电话：* ${card.customerPhone}`,
        ...(showNotes ? [`• *备注：* ${card.vehicleModel}`] : []),
        `• *疗程项目：* ${card.serviceName} (${priceLine})`,
        `• *日期与时间：* ${card.slotStartLocal}`,
        '',
        '请通过下方订金链接完成确认（收到订金前预约为暂时保留状态）：',
        card.depositLink,
      ].join('\n');
    }

    if (lang === 'Tamil') {
      return [
        'உங்கள் மருத்துவ நேர ஸ்லாட் தற்காலிகமாக முன்பதிவு செய்யப்பட்டுள்ளது. விவரங்கள் இதோ:',
        '',
        `• *பெயர்:* ${card.customerName}`,
        `• *தொலைபேசி எண்:* ${card.customerPhone}`,
        ...(showNotes ? [`• *குறிப்பு:* ${card.vehicleModel}`] : []),
        `• *சிகிச்சை:* ${card.serviceName} (${priceLine})`,
        `• *தேதி & நேரம்:* ${card.slotStartLocal}`,
        '',
        'முன்பதிவை உறுதிப்படுத்த கீழே உள்ள முன்பணம் (Deposit) இணைப்பைப் பயன்படுத்தவும்:',
        card.depositLink,
      ].join('\n');
    }

    return [
      'Your appointment slot has been tentatively reserved. Here are your booking details:',
      '',
      `• *Patient Name:* ${card.customerName}`,
      `• *Phone Number:* ${card.customerPhone}`,
      ...(showNotes ? [`• *Notes:* ${card.vehicleModel}`] : []),
      `• *Treatment:* ${card.serviceName} (${priceLine})`,
      `• *Date & Time:* ${card.slotStartLocal}`,
      '',
      'Please use the deposit link below to confirm your appointment (your slot remains tentative until the deposit is received):',
      card.depositLink,
      '',
      'Please let us know if you have any questions or need to reschedule. We look forward to seeing you! 🏥✨',
    ].join('\n');
  },

  photoRetryCopy(lang: Language): string {
    if (lang === 'Malaysian Bahasa Melayu') {
      return 'Maaf, gambar tersebut tidak dapat dimuatkan sebentar tadi. Boleh hantarkan semula gambar tersebut atau kongsikan rawatan yang anda cari?';
    }
    if (lang === 'Simplified Chinese' || lang === 'Traditional Chinese') {
      return '抱歉，刚才未能成功加载图片。请问可以重新发送一次，或直接告诉我您想咨询的疗程吗？';
    }
    return 'Sorry, I could not load the photo properly just now. Could you please send it again or let me know which treatment you are looking for?';
  },
};
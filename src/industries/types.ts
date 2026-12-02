export type IndustryKey = 'auto_detailing' | 'clinic';

export type Language =
  | 'Malaysian English'
  | 'Malaysian Bahasa Melayu'
  | 'Simplified Chinese'
  | 'Traditional Chinese'
  | 'Tamil';

export interface IndustryTenant {
  id: string;
  business_name: string;
  industry?: string | null;
  deposit_link: string | null;
  operating_hours: Record<string, string> | null;
  tone_rules: string | null;
  timezone: string | null;
  address?: string | null;
  google_maps_url?: string | null;
}

export interface IndustryService {
  id: string;
  name: string;
  vehicle_tier: string; // Treated as generic tier/category by each pack
  base_price: number;
  currency: string;
  duration_mins: number;
  description: string | null;
  is_active?: boolean;
}

export interface IndustryBookingCard {
  bookingId: string;
  customerName: string;
  customerPhone: string;
  vehicleModel: string; // Generic subject detail (Vehicle for auto, Concern/Notes for clinic)
  serviceName: string;
  slotStartLocal: string;
  quotedAmount: number;
  currency: string;
  depositLink: string;
  depositPaid: boolean;
}

export interface IndustryPack {
  key: IndustryKey;
  /** Whether the `vehicle_model` / subject field is mandatory before create_booking */
  requireSubjectField: boolean;
  /** Default value stored in `bookings.vehicle_model` when subject is optional & omitted */
  defaultSubjectValue: string;
  /** Label used in Gemini tool schemas & Google Calendar event titles */
  subjectFieldLabel: string;
  subjectFieldDescription: string;
  /** Tier/category inference from customer text (returns null if not applicable) */
  inferTierFromText(text: string): string | null;
  /** Builds the static system prompt for Gemini */
  buildSystemPrompt(tenant: IndustryTenant, services: IndustryService[]): string;
  /** Formats the deterministic WhatsApp booking confirmation card */
  formatBookingCard(card: IndustryBookingCard, lang: Language): string;
  /** Fallback copy when a customer sends an unreadable photo */
  photoRetryCopy(lang: Language): string;
  /** Default prompt injected when a customer sends a photo with no caption */
  defaultPhotoPrompt: string;
}
export type RiskStatus =
  | "KNOWN MALICIOUS"
  | "HIGH RISK / SUSPICIOUS"
  | "NEEDS VERIFICATION"
  | "NO KNOWN THREAT DETECTED"
  | "UNABLE TO VERIFY";

export type InputType =
  | "url"
  | "email"
  | "opportunity"
  | "job_opportunity"
  | "internship_opportunity"
  | "recruitment_message"
  | "page"
  | "text";

export type ContextCategory =
  | "url"
  | "website"
  | "email_inbox"
  | "transactional_email"
  | "event_confirmation"
  | "newsletter"
  | "marketing_message"
  | "referral_program"
  | "paid_training_program"
  | "educational_promotion"
  | "phishing_email"
  | "job_opportunity"
  | "internship_opportunity"
  | "recruitment_message"
  | "email"
  | "general_text"
  | "general_suspicious_content"
  | "unknown"
  | "unknown_content";

export type VerificationStatus =
  | "CORROBORATED"
  | "PARTIALLY_CORROBORATED"
  | "UNVERIFIED"
  | "CONTRADICTED"
  | "UNABLE_TO_VERIFY";

export type IngestionSource =
  | "browser_page"
  | "browser_link"
  | "browser_selection"
  | "context_menu"
  | "manual_paste"
  | "gmail_oauth"
  | "document_upload"
  | "api_direct";

export type CheckCoverageStatus =
  | "completed"
  | "partial"
  | "skipped"
  | "unavailable"
  | "failed";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type EvidenceStrength = "Strong" | "Moderate" | "Weak";
export type SourceType =
  | "threat_intel"
  | "dns_rdap"
  | "redirect_tracer"
  | "deterministic_rule"
  | "email_auth"
  | "ai_extractor"
  | "official_corroboration"
  | "system_coverage";

export interface ConsentMetadata {
  user_initiated: boolean;
  consent_granted: boolean;
  consent_scope: "on_demand_scan" | "opt_in_monitoring" | "gmail_readonly_single";
  consented_at?: string;
}

export interface SourceProvenance {
  source: IngestionSource;
  platform_hint?: string | null;
  page_url?: string | null;
  page_title?: string | null;
}

export interface ExtractedLinkHint {
  url: string;
  anchor_text?: string | null;
}

export interface ContentEnvelope {
  envelope_id?: string;
  input_type: InputType;
  provenance: SourceProvenance;
  consent: ConsentMetadata;
  ai_consent?: boolean;
  primary_url?: string | null;
  title?: string | null;
  text_content?: string | null;
  raw_headers?: string | null;
  sender_email?: string | null;
  reply_to_email?: string | null;
  extracted_links?: ExtractedLinkHint[];
  metadata?: Record<string, string>;
}

export interface UrlAnalyzeRequest {
  url: string;
  source_context?: "whatsapp" | "sms" | "email" | "social_media" | "web" | "other" | null;
  consent_granted: boolean;
}

export interface ClaimEvidenceDTO {
  field_name: string;
  value: string;
  evidence_text: string;
  extraction_method: "deterministic_regex" | "structured_header" | "dom_metadata" | "ai_assisted";
  confidence: "high" | "medium" | "low";
  source_context: string;
}

export type FinancialClaimType =
  | "salary"
  | "internship_stipend"
  | "referral_reward"
  | "program_fee"
  | "registration_fee"
  | "training_fee"
  | "refundable_deposit"
  | "non_refundable_deposit"
  | "commission"
  | "application_fee"
  | "security_deposit"
  | "task_activation_fee"
  | "withdrawal_fee"
  | "payment_deadline"
  | "installment_schedule";

export interface FinancialClaimDTO {
  claim_type: FinancialClaimType;
  amount: string | null;
  currency: string | null;
  payment_direction:
    | "inbound_to_user"
    | "outbound_from_user"
    | "conditional_reward"
    | "schedule_or_deadline"
    | "unknown";
  payment_purpose: string;
  beneficiary: string | null;
  payment_recipient?: string | null;
  payment_method?: string | null;
  payment_timing?:
    | "before_interview"
    | "before_offer"
    | "at_registration"
    | "before_withdrawal"
    | "during_task"
    | "after_joining"
    | "installment_later"
    | "unspecified";
  condition: string | null;
  refundability: "refundable" | "non_refundable" | "unknown";
  refund_claim?: string | null;
  supporting_text: string;
  source_sentence?: string | null;
  source_span?: string | null;
  claim_scope?: "primary_message" | "illustrative_example";
  extraction_method?: "deterministic_regex" | "deterministic_semantic" | "ai_structured" | "merged";
  confidence?: "high" | "medium" | "low";
  provenance?: string | null;
  source_reference: string;
  evidence_strength: EvidenceStrength;
}

export interface IdentityDataRequestDTO {
  requested_items: string[];
  request_purpose?: string | null;
  requester?: string | null;
  process_stage:
    | "unsolicited_initial"
    | "pre_interview_application"
    | "post_offer_verified_onboarding"
    | "post_offer_unverified"
    | "unknown";
  proportionate: boolean;
  independently_verifiable: boolean;
  risk_cues: string[];
  risk_level: "low" | "medium" | "high";
  source_span: string;
  provenance: string;
}

export interface ManipulationSignalDTO {
  signal_type:
    | "telegram_task_recruitment"
    | "pay_to_unlock_task"
    | "withdrawal_restriction"
    | "guaranteed_selection_pressure"
    | "urgency_pressure"
    | "refundable_deposit_manipulation"
    | "upfront_fee_before_interview"
    | "impersonation_or_mismatch"
    | "multilingual_coercion";
  description: string;
  language: "en" | "hi_hinglish" | "mixed";
  severity: Severity;
  source_span: string;
  extraction_method: "deterministic_semantic" | "ai_structured" | "merged";
  confidence: "high" | "medium" | "low";
  provenance: string;
}

export interface ContextualContradictionDTO {
  contradiction_type: string;
  description: string;
  supporting_spans: string[];
  severity: Severity;
}

export interface IdentityClaimDTO {
  role:
    | "sender"
    | "outer_sender"
    | "forwarded_author"
    | "body_mentioned_author"
    | "recipient"
    | "account_owner"
    | "recruiter"
    | "claimed_organization"
    | "verified_organization"
    | "message_author";
  identifier: string | null;
  display_name: string | null;
  provenance: string;
  confidence: "high" | "medium" | "low";
  is_redacted: boolean;
}

export interface ClaimsDTO {
  claimed_company: string | null;
  claimed_organization?: string | null;
  claimed_company_domain: string | null;
  company_location?: string | null;
  role_title: string | null;
  department?: string | null;
  employment_type?: string | null;
  work_mode?: "remote" | "hybrid" | "onsite" | null;
  skills_required?: string[];
  experience_required?: string | null;
  stipend_or_salary: string | null;
  currency?: string | null;
  payment_frequency?: string | null;
  benefits?: string[];
  recruiter_name: string | null;
  sender_name?: string | null;
  sender_email: string | null;
  reply_to_email: string | null;
  application_deadline?: string | null;
  selection_process?: string | null;
  contact_channels: string[];
  requested_actions: string[];
  financial_requests?: string[];
  financial_claims?: FinancialClaimDTO[];
  illustrative_financial_claims?: FinancialClaimDTO[];
  identity_records?: IdentityClaimDTO[];
  sensitive_info_requests?: string[];
  application_urls?: string[];
  source_platform: string | null;
  claim_evidences?: ClaimEvidenceDTO[];
  identity_data_requests?: IdentityDataRequestDTO[];
  manipulation_signals?: ManipulationSignalDTO[];
  contextual_contradictions?: ContextualContradictionDTO[];
  semantic_limitations?: string[];
}

export interface ContextClassificationDTO {
  category: ContextCategory;
  confidence: "high" | "medium" | "low";
  is_recruitment_related: boolean;
  communication_style: "advertisement_post" | "direct_message" | "email" | "web_page" | "unknown";
  contains_application_link: boolean;
  reasons: string[];
  method: "deterministic" | "deterministic_plus_ai";
}

export type VerificationAxisState = "verified" | "unverified" | "contradicted" | "unavailable";

export interface VerificationBreakdownDTO {
  domain_exists: VerificationAxisState;
  organization_identity_corroborated: VerificationAxisState;
  sender_domain_authenticated: VerificationAxisState;
  message_sender_authorized: VerificationAxisState;
  specific_program_verified: VerificationAxisState;
  payment_beneficiary_verified: VerificationAxisState;
}

export interface CompanyVerificationDTO {
  status: VerificationStatus;
  claimed_company: string | null;
  official_website: string | null;
  careers_page_url: string | null;
  verified_claims: string[];
  unverified_claims: string[];
  contradictions: string[];
  sources_checked: string[];
  sources_unavailable: string[];
  limitations: string[];
  verification_breakdown?: VerificationBreakdownDTO | null;
}

export interface RecruiterVerificationDTO {
  status: VerificationStatus;
  recruiter_name: string | null;
  recruiter_email: string | null;
  recruiter_domain: string | null;
  reasons: string[];
  sources_checked: string[];
  sources_unavailable: string[];
  limitations: string[];
}

export interface EmailAttachmentMetaDTO {
  filename: string;
  mime_type: string | null;
  size_bytes: number | null;
}

export interface EmailAuthSummaryDTO {
  spf_header_result: "pass" | "fail" | "softfail" | "neutral" | "none" | "unavailable";
  dkim_header_result: "pass" | "fail" | "none" | "unavailable";
  dmarc_header_result: "pass" | "fail" | "bestguesspass" | "none" | "unavailable";
  dkim_signature_present: boolean;
  dkim_signing_domain: string | null;
  dns_spf_policy_present: boolean | null;
  dns_dmarc_policy: string | null;
  from_domain: string | null;
  reply_to_domain: string | null;
  return_path_domain: string | null;
  received_hop_count: number;
  from_reply_to_mismatch: boolean;
  provider_reported_sources: string[];
  independently_checked_dns: string[];
  unavailable_checks: string[];
  attachments: EmailAttachmentMetaDTO[];
  alignment_notes: string[];
}

export interface DocumentPageCoverageDTO {
  page_number: number;
  method: "native_text" | "ocr" | "native_plus_ocr" | "docx_xml" | "plain_text" | "empty";
  extracted_chars: number;
  ocr_confidence?: number | null;
  status: CheckCoverageStatus;
}

export interface DocumentAnalysisDTO {
  filename: string;
  document_type: "pdf" | "txt" | "docx" | "jpg" | "jpeg" | "png";
  file_size_bytes: number;
  page_count: number | null;
  extracted_chars: number;
  extraction_coverage: "full" | "partial" | "empty";
  ocr_performed?: boolean;
  ocr_provider?: string | null;
  ocr_coverage?: "not_needed" | "full" | "partial" | "unavailable" | "failed";
  ocr_confidence?: number | null;
  extracted_urls_count: number;
  qr_contents?: string[];
  page_coverage?: DocumentPageCoverageDTO[];
  warnings: string[];
}

export interface ClaimProvenanceDTO {
  claim_id: string;
  field_name: string;
  value: string;
  source_text: string;
  page_number?: number | null;
  bounding_box?: number[] | null;
  extraction_method: string;
  ocr_confidence?: number | null;
  claim_confidence: "high" | "medium" | "low";
  is_ai_extracted: boolean;
}

export interface DocumentOrganizationClaimsDTO {
  claimed_company_name?: string | null;
  legal_company_name?: string | null;
  company_domain?: string | null;
  company_registration_number?: string | null;
  country?: string | null;
  jurisdiction?: string | null;
  claimed_address?: string | null;
  parent_organization?: string | null;
}

export interface DocumentIssuerClaimsDTO {
  certificate_issuer?: string | null;
  issuer_domain?: string | null;
  issuer_designation?: string | null;
  claimed_relationship?: string | null;
  accreditation_or_licensing_body?: string | null;
}

export interface DocumentArtifactClaimsDTO {
  document_type:
    | "certificate"
    | "offer_letter"
    | "internship_letter"
    | "experience_letter"
    | "invoice_or_fee_receipt"
    | "general_document";
  certificate_or_reference_id?: string | null;
  issue_date?: string | null;
  expiry_date?: string | null;
  recipient_name?: string | null;
  signature_claims: string[];
  qr_code_contents: string[];
  embedded_urls: string[];
  program_or_employment_details?: string | null;
}

export interface StructuredDocumentClaimsDTO {
  organization: DocumentOrganizationClaimsDTO;
  issuer: DocumentIssuerClaimsDTO;
  document: DocumentArtifactClaimsDTO;
  provenance: ClaimProvenanceDTO[];
  pii_redacted_count: number;
  prompt_injection_signals: string[];
}

export interface DocumentEvidenceItemDTO {
  evidence_id: string;
  claim_id: string;
  source_type:
    | "official_primary"
    | "company_controlled"
    | "independent_reputable"
    | "user_review_or_complaint"
    | "search_snippet"
    | "unavailable_source"
    | "url_scan";
  source_name: string;
  source_url?: string | null;
  retrieved_at: string;
  publication_date?: string | null;
  extracted_fact: string;
  matched_claim: string;
  relationship: "supports" | "contradicts" | "inconclusive";
  authority_level:
    | "authoritative"
    | "official_company"
    | "reputable_third_party"
    | "community_signal"
    | "unverified_snippet"
    | "unavailable";
  confidence: "high" | "medium" | "low";
  limitations: string[];
  retrieval_status:
    | "completed"
    | "partial"
    | "skipped"
    | "unavailable"
    | "failed"
    | "record_not_found";
}

export interface VerificationQuestionResultDTO {
  dimension: string;
  question: string;
  status: "verified" | "contradicted" | "unresolved" | "unavailable" | "manual_required";
  summary: string;
  source_urls: string[];
  limitations: string[];
}

export interface ResearchSummaryDTO {
  provider: string;
  live_research_enabled: boolean;
  live_research_status:
    | "completed"
    | "partial"
    | "not_configured"
    | "failed"
    | "rate_limited"
    | "timed_out";
  queries_executed: number;
  queries_budget: number;
  official_sources_checked: number;
  independent_sources_checked: number;
  cache_hits: number;
  status_reason: string;
}

export interface DocumentVerificationDTO {
  verification_status: "VERIFIED" | "PARTIALLY VERIFIED" | "SUSPICIOUS" | "UNABLE TO VERIFY";
  company_verification: VerificationStatus;
  issuer_verification: VerificationStatus;
  certificate_verification: VerificationStatus;
  extracted_claims: StructuredDocumentClaimsDTO;
  verification_questions: VerificationQuestionResultDTO[];
  research_summary: ResearchSummaryDTO;
  evidence: DocumentEvidenceItemDTO[];
  verified_claims: string[];
  contradictions: string[];
  unresolved_claims: string[];
  unavailable_checks: string[];
  research_coverage: CheckCoverageDTO[];
  limitations: string[];
  checked_at: string;
}

export interface EmailAnalyzeRequest {
  sender_email?: string | null;
  reply_to_email?: string | null;
  subject: string;
  body_text: string;
  raw_headers?: string | null;
  consent_granted: boolean;
  ai_consent?: boolean;
}

export interface GmailStatusResponse {
  configured: boolean;
  connected: boolean;
  account_email: string | null;
  scope: string | null;
  permissions_summary: string;
  oauth_setup_required: boolean;
}

export interface GmailConnectResponse {
  authorization_url: string;
  state: string;
  scope: string;
  permissions_disclosure: string;
}

export interface GmailDisconnectResponse {
  disconnected: boolean;
  revoked_remotely: boolean;
}

export interface GmailMessageSummaryDTO {
  message_id: string;
  thread_id: string | null;
  subject: string;
  sender: string;
  date: string | null;
  snippet: string;
}

export interface GmailMessagesResponse {
  account_email: string | null;
  messages: GmailMessageSummaryDTO[];
}

export interface FindingDTO {
  finding_id: string;
  signal_code: string;
  title: string;
  description: string;
  severity: Severity;
  evidence_strength: EvidenceStrength;
  source_type: SourceType;
  source_reference: string;
  observed_at: string;
  checked_at: string;
  method: string;
  verification_method?: string | null;
  confidence?: "high" | "medium" | "low" | null;
  limitations?: string[];
  provider?: string | null;
  indicator_type?: "url" | "domain" | "ip" | "certificate" | "path_pattern" | "campaign" | "other" | null;
  indicator_value?: string | null;
  match_category?: string | null;
  freshness?: "live" | "cached_fresh" | "cached_stale" | "historical" | "unknown" | null;
  coverage: CheckCoverageStatus;
  correlation_group: string;
  recommended_action?: string | null;
}

export interface DomainReputationDTO {
  registrable_domain: string;
  domain_age_days?: number | null;
  has_spf?: boolean | null;
  has_mx?: boolean | null;
  uses_https?: boolean | null;
  infrastructure_drift_detected?: boolean;
  compromised_path_suspected?: boolean;
  shared_hosting_detected?: boolean;
  prior_observations_count?: number;
  notes?: string[];
}

export interface ThreatCampaignHintDTO {
  relationship_type:
    | "domain_to_ip"
    | "domain_to_redirect"
    | "domain_to_threat_feed"
    | "domain_to_campaign"
    | "shared_infrastructure_context";
  target_value: string;
  campaign_id?: string | null;
  provider?: string | null;
  confidence: "high" | "medium" | "low";
  shared_infrastructure_only?: boolean;
  observed_at?: string | null;
}

export interface UrlScanDTO {
  raw_url: string;
  normalized_url: string | null;
  registrable_domain: string | null;
  is_idn_punycode: boolean;
  redirect_chain: string[];
  final_url: string | null;
  final_domain: string | null;
  threat_intel_hits: string[];
  dns_resolved: boolean;
  domain_age_days: number | null;
  url_status: RiskStatus;
  destination_kind?:
    | "official_portal"
    | "enterprise_ats"
    | "google_forms"
    | "third_party_form"
    | "unknown_destination"
    | null;
  is_user_content_hosting?: boolean;
  finding_codes: string[];
  reputation?: DomainReputationDTO | null;
  campaign_hints?: ThreatCampaignHintDTO[];
}

export type CheckCoverageCategory =
  | "url_normalization"
  | "threat_intel"
  | "dns_rdap"
  | "redirect_analysis"
  | "domain_reputation"
  | "campaign_correlation"
  | "content_analysis"
  | "entity_verification"
  | "email_authentication"
  | "document_extraction"
  | "document_verification"
  | "live_research"
  | "ai_extraction"
  | "policy_engine";

export interface CheckCoverageDTO {
  check_name: string;
  category: CheckCoverageCategory;
  status: CheckCoverageStatus;
  applicable: boolean;
  detail?: string | null;
}

export interface RiskReportResponse {
  scan_id: string;
  input_type: InputType;
  context_category: ContextCategory;
  classification?: ContextClassificationDTO | null;
  status: RiskStatus;
  summary: string;
  claims: ClaimsDTO;
  company_verification?: CompanyVerificationDTO | null;
  recruiter_verification?: RecruiterVerificationDTO | null;
  email_auth?: EmailAuthSummaryDTO | null;
  document_analysis?: DocumentAnalysisDTO | null;
  document_verification?: DocumentVerificationDTO | null;
  findings: FindingDTO[];
  urls: UrlScanDTO[];
  checks_performed: string[];
  checks_not_performed: string[];
  check_coverage?: CheckCoverageDTO[];
  coverage_ratio?: number | null;
  confidence_limitations: string[];
  recommended_action: string;
  checked_at: string;
}

export interface ErrorDetailDTO {
  field: string;
  issue: string;
}

export interface ErrorResponse {
  error: {
    code: string;
    message: string;
    correlation_id: string;
    details: ErrorDetailDTO[];
  };
}

export type UserAssertionVerdict =
  | "looks_legitimate"
  | "suspicious"
  | "confirmed_fraudulent";

export interface UserReportAssertionRequest {
  scan_id: string;
  verdict: UserAssertionVerdict;
  context_category?: ContextCategory | null;
  note?: string | null;
}

export interface UserReportAssertionDTO {
  assertion_id: string;
  scan_id: string;
  verdict: UserAssertionVerdict;
  source_type: "user_assertion";
  is_independently_verified: false;
  note: string | null;
  reported_at: string;
  disclaimer: string;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  version: string;
  timestamp: string;
  components: {
    database: "ready" | "unavailable";
    threat_intel: {
      configured_providers: number;
      mode: "disabled" | "enabled";
    };
    ai_extraction: {
      provider: string;
      fallback_mode: "deterministic_ready";
    };
  };
}

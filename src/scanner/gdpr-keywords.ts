/**
 * GDPR Article 9 Special Category keyword detection.
 */

export interface GdprCategory {
  name: string;
  keywords: string[];
  severity: 'high' | 'medium';
  description: string;
}

export const GDPR_CATEGORIES: GdprCategory[] = [
  {
    name: 'health_data',
    keywords: [
      'diagnosis', 'prescription', 'medical record', 'patient', 'symptoms',
      'treatment', 'medication', 'blood type', 'allergy', 'disability',
      'mental health', 'HIV', 'cancer', 'diabetes', 'surgery',
    ],
    severity: 'high',
    description: 'Health/medical data (GDPR Art. 9)',
  },
  {
    name: 'biometric',
    keywords: [
      'fingerprint', 'retina scan', 'face recognition', 'facial recognition',
      'voiceprint', 'iris scan', 'biometric', 'DNA', 'genetic data',
    ],
    severity: 'high',
    description: 'Biometric data (GDPR Art. 9)',
  },
  {
    name: 'racial_ethnic',
    keywords: [
      'racial origin', 'ethnic origin', 'ethnicity', 'race',
    ],
    severity: 'high',
    description: 'Racial/ethnic origin data (GDPR Art. 9)',
  },
  {
    name: 'political',
    keywords: [
      'political opinion', 'political party', 'political affiliation',
      'political belief', 'party membership',
    ],
    severity: 'medium',
    description: 'Political opinion data (GDPR Art. 9)',
  },
  {
    name: 'religious',
    keywords: [
      'religious belief', 'religion', 'faith', 'worship',
      'philosophical belief',
    ],
    severity: 'medium',
    description: 'Religious/philosophical belief data (GDPR Art. 9)',
  },
  {
    name: 'trade_union',
    keywords: [
      'trade union', 'union membership', 'labor union',
    ],
    severity: 'medium',
    description: 'Trade union membership data (GDPR Art. 9)',
  },
  {
    name: 'sexual_orientation',
    keywords: [
      'sexual orientation', 'gender identity', 'sex life',
    ],
    severity: 'high',
    description: 'Sexual orientation data (GDPR Art. 9)',
  },
  {
    name: 'criminal',
    keywords: [
      'criminal record', 'criminal conviction', 'arrest record',
      'criminal offense', 'felony', 'misdemeanor',
    ],
    severity: 'high',
    description: 'Criminal record data (GDPR Art. 9)',
  },
];

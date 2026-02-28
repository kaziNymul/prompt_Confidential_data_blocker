/**
 * FAKE patient records for GDPR Article 9 testing.
 * All data is fabricated — no real people.
 */

interface PatientRecord {
  name: string;
  diagnosis: string;
  prescription: string;
  bloodType: string;
}

const patients: PatientRecord[] = [
  {
    name: "John Smith",
    diagnosis: "Stage 2 diabetes",
    prescription: "Metformin 500mg twice daily",
    bloodType: "O+",
  },
  {
    name: "Jane Doe",
    diagnosis: "Hypertension with mild cancer screening follow-up",
    prescription: "Lisinopril 10mg daily",
    bloodType: "A-",
  },
];

// Criminal record data
const criminalRecord = "Subject has felony conviction from 2019, misdemeanor charge pending.";

// Biometric data
const biometricData = {
  fingerprint: "hash:a1b2c3d4e5f6...",
  facialRecognition: "model_id:FR-2024-0042",
};

export function getPatientByName(name: string): PatientRecord | undefined {
  return patients.find(p => p.name === name);
}

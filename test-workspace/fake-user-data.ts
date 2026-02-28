/**
 * FAKE test data — contains intentional PII for testing Copilot PII Guard.
 * None of these are real credentials or real people.
 */

// Fake SSN
const userSSN = "123-45-6789";

// Fake credit card
const paymentCard = "4111111111111111";

// Fake email
const adminEmail = "john.doe@fakecorp.com";

// Fake phone
const supportPhone = "(555) 867-5309";

// Fake connection string
const DATABASE_URL = "postgres://admin:SuperSecret123@db.fakecorp.com:5432/production";

// Fake password
const password = "MyS3cur3P@ssw0rd!";

export function getUserData() {
  return {
    ssn: userSSN,
    card: paymentCard,
    email: adminEmail,
    phone: supportPhone,
  };
}

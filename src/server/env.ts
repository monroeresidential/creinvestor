export interface EmailQueueMessage {
  deliveryId: string;
}

export interface EmailAddress {
  email: string;
  name?: string;
}

export interface EmailAttachment {
  filename: string;
  content: string | ArrayBuffer | ArrayBufferView;
  contentType: string;
}

export interface EmailMessageBuilder {
  from: string | EmailAddress;
  to: string | EmailAddress | Array<string | EmailAddress>;
  cc?: string | EmailAddress | Array<string | EmailAddress>;
  bcc?: string | EmailAddress | Array<string | EmailAddress>;
  replyTo?: string | EmailAddress;
  subject: string;
  text?: string;
  html?: string;
  headers?: Record<string, string>;
  attachments?: EmailAttachment[];
}

export interface EmailSendBinding {
  send(message: EmailMessageBuilder | EmailMessage): Promise<{ messageId?: string } | void>;
}

export interface Env {
  DB: D1Database;
  DOCS_BUCKET: R2Bucket;
  APP_CACHE: KVNamespace;
  SECURITY_LIMITER: DurableObjectNamespace;
  AUDIT_SEQUENCER: DurableObjectNamespace;
  EMAIL_QUEUE: Queue<EmailQueueMessage>;
  EMAIL_DLQ: Queue<EmailQueueMessage>;
  EMAIL: EmailSendBinding;
  ASSETS?: Fetcher;

  // Secrets & runtime flags
  ENCRYPTION_MASTER_KEY?: string;
  ENCRYPTION_MASTER_KEY_PREVIOUS?: string;
  SETUP_TOKEN?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  DEV_ALLOW_LOCALHOST?: string;
}

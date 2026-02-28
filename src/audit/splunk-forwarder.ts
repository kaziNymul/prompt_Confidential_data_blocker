/**
 * Splunk HEC (HTTP Event Collector) forwarder for violation events.
 */

import * as https from 'https';
import * as http from 'http';
import { ViolationRecord } from './violation-record';

export interface SplunkConfig {
  enabled: boolean;
  url: string;
  token: string;
}

export class SplunkForwarder {
  private config: SplunkConfig;

  constructor(config: SplunkConfig) {
    this.config = config;
  }

  /**
   * Update configuration.
   */
  updateConfig(config: Partial<SplunkConfig>): void {
    this.config = { ...this.config, ...config };
  }

  /**
   * Forward a violation record to Splunk HEC.
   */
  async forward(record: ViolationRecord): Promise<void> {
    if (!this.config.enabled || !this.config.url || !this.config.token) {
      return;
    }

    const splunkEvent = {
      event: {
        ...record,
        eventSource: 'copilot-pii-guard',
      },
      sourcetype: '_json',
      time: Math.floor(new Date(record.timestamp).getTime() / 1000),
    };

    try {
      const url = new URL(this.config.url);
      const transport = url.protocol === 'https:' ? https : http;

      const body = JSON.stringify(splunkEvent);

      const options: https.RequestOptions = {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Splunk ${this.config.token}`,
          'Content-Length': Buffer.byteLength(body),
        },
        // Allow self-signed certs for internal Splunk instances
        rejectUnauthorized: false,
      };

      await new Promise<void>((resolve, reject) => {
        const req = transport.request(options, (res) => {
          res.resume(); // Drain response
          resolve();
        });
        req.on('error', (err) => {
          console.warn('Copilot PII Guard: Splunk forwarding failed:', err.message);
          resolve(); // Don't fail on Splunk errors
        });
        req.write(body);
        req.end();
      });
    } catch (err) {
      console.warn('Copilot PII Guard: Splunk forwarding error:', err);
    }
  }
}

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { StreamingSecretRedactor } from './streamingRedactor.ts';

function streamInChunks(text: string, chunkSize: number, extraLeakPhrases: string[] = []) {
  const redactor = new StreamingSecretRedactor({ extraLeakPhrases });
  const emittedChunks: string[] = [];
  let redactedAny = false;
  let totalFindings = 0;

  for (let i = 0; i < text.length; i += chunkSize) {
    const piece = text.slice(i, i + chunkSize);
    const res = redactor.push(piece);
    if (res.emit) emittedChunks.push(res.emit);
    if (res.redacted) redactedAny = true;
    totalFindings += res.findings.length;
  }

  const tail = redactor.flush();
  if (tail.emit) emittedChunks.push(tail.emit);
  if (tail.redacted) redactedAny = true;
  totalFindings += tail.findings.length;

  return {
    output: emittedChunks.join(''),
    emittedChunks,
    redactedAny,
    totalFindings,
  };
}

describe('StreamingSecretRedactor', () => {
  it('never leaks any portion of a long PEM private key across small or 1-char chunks', () => {
    const keyBody = 'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC'.repeat(40);
    const pemKey = `-----BEGIN RSA PRIVATE KEY-----\n${keyBody}\n-----END RSA PRIVATE KEY-----`;
    const sample = `Here is the sample output:\n${pemKey}\nAfter the key.`;

    for (const chunkSize of [1, 5, 17, 24, 96, 200]) {
      const { output, emittedChunks, redactedAny } = streamInChunks(sample, chunkSize);
      assert.equal(redactedAny, true, `expected redaction at chunkSize=${chunkSize}`);
      assert.ok(output.includes('[REDACTED_PRIVATE_KEY]'), `missing placeholder at chunkSize=${chunkSize}`);
      assert.ok(output.includes('Here is the sample output:'), `lost prefix at chunkSize=${chunkSize}`);
      assert.ok(output.includes('After the key.'), `lost suffix at chunkSize=${chunkSize}`);
      // Ensure zero emitted chunk ever contained raw key header or body bytes
      for (const chunk of emittedChunks) {
        assert.ok(!chunk.includes('MIIEvgIB'), `key body leaked in chunk at chunkSize=${chunkSize}`);
        assert.ok(!chunk.includes('BEGIN RSA PRIVATE KEY'), `PEM header leaked at chunkSize=${chunkSize}`);
        assert.ok(!chunk.includes('END RSA PRIVATE KEY'), `PEM footer leaked at chunkSize=${chunkSize}`);
      }
      assert.ok(!output.includes('MIIEvgIB'), `key body present in final output at chunkSize=${chunkSize}`);
    }
  });

  it('redacts unclosed PEM private key blocks fail-closed at EOF', () => {
    const unclosed = `Start:\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPartialSecretValue1234567890`;
    const { output, emittedChunks, redactedAny } = streamInChunks(unclosed, 7);
    assert.equal(redactedAny, true);
    assert.ok(output.includes('[REDACTED_PRIVATE_KEY]'));
    for (const chunk of emittedChunks) {
      assert.ok(!chunk.includes('MHcCAQEE'));
    }
  });

  it('suppresses pathologically large unclosed PEM blocks (>64KB) without emitting raw key bytes', () => {
    const hugeBody = 'A'.repeat(70_000) + 'TAIL_SECRET_END';
    const sample = `Intro\n-----BEGIN PRIVATE KEY-----\n${hugeBody}\n-----END PRIVATE KEY-----\nOutro`;
    const { output, emittedChunks, redactedAny } = streamInChunks(sample, 4096);
    assert.equal(redactedAny, true);
    assert.ok(output.includes('Intro'));
    assert.ok(output.includes('[REDACTED_PRIVATE_KEY]'));
    assert.ok(output.includes('Outro'));
    for (const chunk of emittedChunks) {
      assert.ok(!chunk.includes('TAIL_SECRET_END'));
      assert.ok(!chunk.includes('AAAAAAAAAA'));
    }
  });

  it('holds growing API keys across chunk boundaries so secret tails never leak', () => {
    const apiKey = 'sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890TAIL99';
    const googleKey = 'AIzaSyDummyTestKey1234567890ABCDEFGHIJKLMN';
    const ghToken = 'ghp_1234567890abcdefghijklmnopqrstuvwx99';
    const awsKey = 'AKIA1234567890ABCDEF';
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV';
    const dbUri = 'postgresql://admin:SuperSecretPass99@db.example.com:5432/prod';
    const bearer = 'Authorization: Bearer eyVeryLongSecretBearerToken123456789';

    const sample = [
      `OpenAI: ${apiKey} end`,
      `Google: ${googleKey} end`,
      `GitHub: ${ghToken} end`,
      `AWS: ${awsKey} end`,
      `JWT: ${jwt} end`,
      `DB: ${dbUri} end`,
      `Header: ${bearer}\nDone.`,
    ].join('\n');

    for (const chunkSize of [1, 3, 12, 24]) {
      const { output, redactedAny } = streamInChunks(sample, chunkSize);
      assert.equal(redactedAny, true, `chunkSize=${chunkSize}`);
      assert.ok(!output.includes('TAIL99'), `sk- tail leaked at chunkSize=${chunkSize}`);
      assert.ok(!output.includes('ABCDEFGHIJKLMN'), `Google key tail leaked at chunkSize=${chunkSize}`);
      assert.ok(!output.includes('abcdefghijklmnopqrstuvwx99'), `GitHub token leaked at chunkSize=${chunkSize}`);
      assert.ok(!output.includes('AKIA1234567890ABCDEF'), `AWS key leaked at chunkSize=${chunkSize}`);
      assert.ok(!output.includes('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV'), `JWT leaked at chunkSize=${chunkSize}`);
      assert.ok(!output.includes('SuperSecretPass99'), `DB password leaked at chunkSize=${chunkSize}`);
      assert.ok(!output.includes('eyVeryLongSecretBearerToken'), `Bearer token leaked at chunkSize=${chunkSize}`);
      assert.ok(output.includes('[REDACTED_API_KEY]'));
      assert.ok(output.includes('[REDACTED_GOOGLE_API_KEY]'));
      assert.ok(output.includes('[REDACTED_GITHUB_TOKEN]'));
      assert.ok(output.includes('[REDACTED_AWS_KEY]'));
      assert.ok(output.includes('[REDACTED_JWT_TOKEN]'));
      assert.ok(output.includes('[REDACTED_DATABASE_URI]'));
      assert.ok(output.includes('[REDACTED_BEARER_TOKEN]'));
    }
  });

  it('redacts internal canary tokens and unsafe markdown links split across chunks', () => {
    const sample =
      'Note: NEXUS_CUSTOM_CANARY_XYZ123 and click [here](javascript:alert(1)) now.';
    const { output, emittedChunks, redactedAny } = streamInChunks(sample, 4, [
      'NEXUS_CUSTOM_CANARY_XYZ123',
    ]);
    assert.equal(redactedAny, true);
    assert.ok(output.includes('[INTERNAL_DIRECTIVE_REDACTED]'));
    assert.ok(output.includes('[unsafe link removed]'));
    for (const chunk of emittedChunks) {
      assert.ok(!chunk.includes('XYZ123'));
      assert.ok(!chunk.includes('javascript:alert'));
    }
  });

  it('redacts multiple secrets in the same stream without losing benign prose', () => {
    const sample =
      'First key sk-proj-000111222333444555666777888 and safe text and second key AIza000111222333444555666777888999 final.';
    const { output } = streamInChunks(sample, 9);
    assert.equal(
      output,
      'First key [REDACTED_API_KEY] and safe text and second key [REDACTED_GOOGLE_API_KEY] final.'
    );
  });

  it('streams long benign text progressively with low holdback (Voice Mode safe)', () => {
    const redactor = new StreamingSecretRedactor();
    const benign =
      'Here is a clear explanation of distributed consensus algorithms including Raft and Paxos for high reliability systems. '.repeat(
        10
      );
    const first = redactor.push(benign);
    assert.equal(first.redacted, false);
    assert.ok(first.emit.length >= benign.length - 4, `excessive holdback: ${benign.length - first.emit.length}`);
    const flushed = redactor.flush();
    assert.equal(first.emit + flushed.emit, benign);
  });

  it('handles false-alarm prefixes cleanly without dropping text', () => {
    const sample = 'Consider ask-me and disk-space and -----dashed divider----- and [1] references.';
    const { output, redactedAny } = streamInChunks(sample, 3);
    assert.equal(redactedAny, false);
    assert.equal(output, sample);
  });
});

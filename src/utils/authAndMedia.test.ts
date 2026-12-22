import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getPasswordStrength,
  validateEmailFormat,
  validateLoginForm,
  validatePasswordStrength,
  validateSignUpForm,
} from './authValidation';
import { buildDictationValue, mapSpeechErrorToMessage } from './voiceTyping';
import {
  formatRecordingDuration,
  getAudioFileExtension,
  mapMediaErrorToMessage,
  selectSupportedAudioMimeType,
} from './audioRecorder';
import { isAllowedAudioMime, isAllowedBinaryMime, verifyBinaryMagicBytes } from './security';

test('auth email and password validators enforce required rules and mismatch checks', () => {
  assert.equal(validateEmailFormat('user@example.com'), null);
  assert.ok(validateEmailFormat(''));
  assert.ok(validateEmailFormat('not-an-email'));
  assert.ok(validateEmailFormat('missing@domain'));

  assert.ok(validatePasswordStrength('short1A'));
  assert.ok(validatePasswordStrength('lowercase123'));
  assert.ok(validatePasswordStrength('UPPERCASE123'));
  assert.ok(validatePasswordStrength('NoNumbersHere'));
  assert.equal(validatePasswordStrength('StrongPass1!'), null);

  assert.equal(getPasswordStrength('StrongPass1!').label, 'Strong');
  assert.equal(getPasswordStrength('abc').label, 'Too weak');

  const badSignup = validateSignUpForm({
    fullName: 'A',
    email: 'invalid',
    password: 'weak',
    confirmPassword: 'different',
  });
  assert.equal(badSignup.ok, false);
  assert.ok(badSignup.errors.fullName);
  assert.ok(badSignup.errors.email);
  assert.ok(badSignup.errors.password);
  assert.ok(badSignup.errors.confirmPassword);

  const mismatch = validateSignUpForm({
    fullName: 'Alex Morgan',
    email: 'alex@example.com',
    password: 'Password1!',
    confirmPassword: 'Password2!',
  });
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.errors.confirmPassword, 'Passwords do not match.');

  const okSignup = validateSignUpForm({
    fullName: 'Alex Morgan',
    email: 'alex@example.com',
    password: 'Password1!',
    confirmPassword: 'Password1!',
  });
  assert.equal(okSignup.ok, true);

  const badLogin = validateLoginForm({ email: 'bad', password: '' });
  assert.equal(badLogin.ok, false);
  assert.ok(badLogin.errors.email);
  assert.ok(badLogin.errors.password);

  assert.equal(validateLoginForm({ email: 'alex@example.com', password: 'secret' }).ok, true);
});

test('voice typing builder prevents duplicate boundary words and preserves existing composer text', () => {
  assert.equal(buildDictationValue('', 'hello world', ''), 'hello world');
  assert.equal(buildDictationValue('Draft:', 'hello world', ''), 'Draft: hello world');
  assert.equal(buildDictationValue('Draft: ', 'hello world', ''), 'Draft: hello world');
  assert.equal(
    buildDictationValue('Notes:', 'please summarize this', 'this document quickly'),
    'Notes: please summarize this document quickly'
  );
  assert.equal(buildDictationValue('Keep me', '', ''), 'Keep me');

  assert.ok(mapSpeechErrorToMessage('not-allowed')?.toLowerCase().includes('permission'));
  assert.ok(mapSpeechErrorToMessage('audio-capture')?.toLowerCase().includes('microphone'));
  assert.ok(mapSpeechErrorToMessage('network')?.toLowerCase().includes('network'));
  assert.equal(mapSpeechErrorToMessage('aborted'), null);
});

test('audio recorder helpers select MIME types, format durations, and map device errors', () => {
  assert.equal(
    selectSupportedAudioMimeType((m) => m === 'audio/mp4'),
    'audio/mp4'
  );
  assert.equal(
    selectSupportedAudioMimeType((m) => m.startsWith('audio/webm')),
    'audio/webm;codecs=opus'
  );
  assert.equal(selectSupportedAudioMimeType(() => false), '');

  assert.equal(getAudioFileExtension('audio/webm;codecs=opus'), 'webm');
  assert.equal(getAudioFileExtension('audio/mp4'), 'm4a');
  assert.equal(getAudioFileExtension('audio/ogg;codecs=opus'), 'ogg');
  assert.equal(getAudioFileExtension('audio/x-wav'), 'wav');

  assert.equal(formatRecordingDuration(0), '00:00');
  assert.equal(formatRecordingDuration(65), '01:05');
  assert.equal(formatRecordingDuration(-3), '00:00');

  assert.ok(mapMediaErrorToMessage({ name: 'NotAllowedError' }).toLowerCase().includes('permission'));
  assert.ok(mapMediaErrorToMessage({ name: 'NotFoundError' }).toLowerCase().includes('no microphone'));
  assert.ok(mapMediaErrorToMessage({ name: 'NotReadableError' }).toLowerCase().includes('in use'));
});

test('audio magic-byte verification allows real containers and blocks spoofed uploads', () => {
  const webmB64 = Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81]).toString('base64');
  const oggB64 = Buffer.from('OggS\x00\x02\x00\x00', 'binary').toString('base64');
  const wavB64 = Buffer.from('RIFF\x24\x00\x00\x00WAVEfmt ', 'binary').toString('base64');
  const mp4B64 = Buffer.from('\x00\x00\x00\x18ftypM4A ', 'binary').toString('base64');
  const mp3B64 = Buffer.from('ID3\x03\x00\x00\x00\x00', 'binary').toString('base64');
  const spoofedHtml = Buffer.from('<html><script>alert(1)</script></html>', 'utf8').toString('base64');

  assert.equal(isAllowedAudioMime('audio/webm;codecs=opus'), true);
  assert.equal(isAllowedBinaryMime('audio/webm'), true);
  assert.equal(isAllowedBinaryMime('audio/mp4'), true);
  assert.equal(isAllowedBinaryMime('image/svg+xml'), false);

  assert.equal(verifyBinaryMagicBytes('audio/webm', webmB64), true);
  assert.equal(verifyBinaryMagicBytes('audio/ogg', oggB64), true);
  assert.equal(verifyBinaryMagicBytes('audio/wav', wavB64), true);
  assert.equal(verifyBinaryMagicBytes('audio/mp4', mp4B64), true);
  assert.equal(verifyBinaryMagicBytes('audio/mpeg', mp3B64), true);

  assert.equal(verifyBinaryMagicBytes('audio/webm', spoofedHtml), false);
  assert.equal(verifyBinaryMagicBytes('audio/mp4', spoofedHtml), false);
  assert.equal(verifyBinaryMagicBytes('audio/wav', spoofedHtml), false);
});

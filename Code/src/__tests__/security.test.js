import { describe, it, expect } from 'vitest';
import {
  sanitizePath,
  isPathSafe,
  escapeHtml,
  parseSafeUrl,
  parseYouTubeUrl,
  isSafeZipEntry,
  getMediaType,
} from '../lib/security';

describe('sanitizePath', () => {
  it('rejects traversal, absolute paths and null bytes', () => {
    expect(sanitizePath('../secret.txt')).toBeNull();
    expect(sanitizePath('a/../../b')).toBeNull();
    expect(sanitizePath('C:\\Windows\\system.ini')).toBeNull();
    expect(sanitizePath('/etc/passwd')).toBeNull();
    expect(sanitizePath('ok\u0000.txt')).toBeNull();
  });

  it('normalises a safe relative path', () => {
    expect(sanitizePath('thumbnails\\cover.jpg')).toBe('thumbnails/cover.jpg');
    expect(sanitizePath('./cover.jpg')).toBe('./cover.jpg');
  });
});

describe('escapeHtml', () => {
  it('escapes HTML-significant characters', () => {
    expect(escapeHtml('<img src=x onerror="alert(1)">'))
      .not.toContain('<img');
    expect(escapeHtml('a & b')).toContain('&amp;');
  });
});

describe('parseSafeUrl', () => {
  it('allows http(s) and rejects dangerous schemes', () => {
    expect(parseSafeUrl('https://example.com/a')).not.toBeNull();
    expect(parseSafeUrl('javascript:alert(1)')).toBeNull();
    expect(parseSafeUrl('data:text/html,<script>')).toBeNull();
  });
});

describe('parseYouTubeUrl', () => {
  it('extracts video ids from common forms', () => {
    expect(parseYouTubeUrl('https://youtu.be/dQw4w9WgXcQ')?.videoId).toBe('dQw4w9WgXcQ');
    expect(parseYouTubeUrl('https://www.youtube.com/watch?v=dQw4w9WgXcQ')?.videoId).toBe('dQw4w9WgXcQ');
  });
});

describe('isSafeZipEntry', () => {
  it('rejects zip-slip entries', () => {
    expect(isSafeZipEntry('../evil.txt', '/tmp/out')).toBe(false);
    expect(isSafeZipEntry('folder/safe.txt', '/tmp/out')).toBe(true);
  });
});

describe('getMediaType', () => {
  it('maps common extensions', () => {
    expect(getMediaType('song.mp3')).toBe('audio');
    expect(getMediaType('movie.mp4')).toBe('video');
  });
});

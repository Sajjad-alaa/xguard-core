import { describe, expect, it } from 'vitest';
import {
  deletePostureBody,
  escapeMarkdown,
} from '../src/pages/PostureChecksPage/confirmDeletePosture';

describe('posture delete confirmation', () => {
  it('lists the firewall rules that require the policy', () => {
    const body = deletePostureBody('Laptops', ['critical-db', 'admin ssh']);
    expect(body).toContain("can't be deleted");
    expect(body).toContain('- critical\\-db');
    expect(body).toContain('- admin ssh');
  });

  it('asks plainly when no rule requires the policy', () => {
    const body = deletePostureBody('Laptops', []);
    expect(body).toContain('Delete posture policy **Laptops**');
    expect(body).not.toContain("can't be deleted");
  });

  it('shows names as text, not Markdown', () => {
    expect(escapeMarkdown('[x](javascript:alert(1))')).toBe(
      '\\[x\\]\\(javascript:alert\\(1\\)\\)',
    );
  });
});

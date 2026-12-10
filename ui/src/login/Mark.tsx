// The Flintwall mark (assets/brand/README.md): one polygon with its mortar joints cut out, in one flat colour that
// follows the page's theme (CSS: --fw-mark). Drawn inline so the login needs no extra request, and the policy,
// which allows same-origin files only, has nothing to refuse. The mask's id is fixed: one mark per page.
export function Mark({ size = 64 }: { size?: number }) {
  return (
    <svg className="fw-mark" viewBox="0 0 64 64" width={size} height={size} role="img" aria-label="Flintwall" data-testid="login-mark">
      <mask id="fw-mark-m" maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64">
        <polygon points="22.0,3.0 47.0,8.0 59.5,30.0 52.0,56.0 24.5,61.0 7.0,44.0 4.5,18.0" fill="#fff" />
        <path d="M2 22.5 L62 22.5 M2 41.5 L62 41.5 M30.8 2.0 L32.0 23.5 M19.5 21.5 L20.8 42.5 M43.2 21.5 L44.5 42.5 M32.0 40.5 L33.2 62.0" stroke="#000" strokeWidth="3" />
      </mask>
      <rect width="64" height="64" mask="url(#fw-mark-m)" />
    </svg>
  );
}

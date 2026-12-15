import { useId } from 'react';

interface CipherPixLogoProps {
  size?: number;
  showWordmark?: boolean;
  className?: string;
}

/**
 * Modern geometric brand mark for CipherPix:
 * A precision sapphire-cobalt squircle framing a clean open Cipher "C"
 * and a centered luminous pixel core.
 */
export function CipherPixMark({
  size = 30,
  className = '',
}: {
  size?: number;
  className?: string;
}) {
  const uid = useId().replace(/:/g, '');
  const tileGradId = `cp-tile-${uid}`;
  const coreGradId = `cp-core-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={`shrink-0 ${className}`}
    >
      <defs>
        <linearGradient
          id={tileGradId}
          x1="3"
          y1="2"
          x2="29"
          y2="30"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#3B82F6" />
          <stop offset="52%" stopColor="#2563EB" />
          <stop offset="100%" stopColor="#1E3A8A" />
        </linearGradient>
        <linearGradient
          id={coreGradId}
          x1="17"
          y1="12.5"
          x2="23.5"
          y2="19.5"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#E0F2FE" />
          <stop offset="100%" stopColor="#93C5FD" />
        </linearGradient>
      </defs>

      {/* Modern rounded squircle surface */}
      <rect
        x="1"
        y="1"
        width="30"
        height="30"
        rx="9"
        fill={`url(#${tileGradId})`}
      />
      {/* Tactile inner rim highlight */}
      <rect
        x="1.5"
        y="1.5"
        width="29"
        height="29"
        rx="8.5"
        stroke="#FFFFFF"
        strokeOpacity="0.2"
        strokeWidth="1"
      />

      {/* Balanced open Cipher C */}
      <path
        d="M20.5 9.2H14.8C11.4 9.2 9.8 10.8 9.8 14.2V17.8C9.8 21.2 11.4 22.8 14.8 22.8H20.5"
        stroke="#FFFFFF"
        strokeWidth="3.6"
        strokeLinecap="round"
      />

      {/* Luminous encoded pixel core */}
      <rect
        x="17.2"
        y="13"
        width="6"
        height="6"
        rx="1.8"
        fill={`url(#${coreGradId})`}
      />
    </svg>
  );
}

export function CipherPixLogo({
  size = 30,
  showWordmark = true,
  className = '',
}: CipherPixLogoProps) {
  return (
    <span className={`inline-flex items-center gap-2.5 select-none ${className}`}>
      <CipherPixMark size={size} />
      {showWordmark && (
        <span className="font-display text-[20px] font-bold tracking-[-0.035em] text-[var(--cp-ink)] leading-none">
          Cipher<span className="text-blue-600 dark:text-blue-400">Pix</span>
        </span>
      )}
    </span>
  );
}

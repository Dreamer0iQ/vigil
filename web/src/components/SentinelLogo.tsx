import { useMantineColorScheme } from "@mantine/core";

interface SentinelLogoProps {
  size?: number;
}

export function SentinelLogo({ size = 22 }: SentinelLogoProps) {
  const { colorScheme } = useMantineColorScheme();
  const dark = colorScheme !== "light";
  const bg = dark ? "#000000" : "#ffffff";
  const border = dark ? "#27272a" : "#d4d4d8";
  const ring = dark ? "#52525b" : "#a1a1aa";
  const fg = dark ? "#ffffff" : "#000000";

  return (
    <svg
      viewBox="0 0 96 96"
      width={size}
      height={size}
      aria-hidden="true"
      style={{ display: "block", flexShrink: 0 }}
    >
      <rect x="1" y="1" width="94" height="94" rx="20" fill={bg} stroke={border} strokeWidth="2.5" />
      <circle cx="48" cy="48" r="29" fill="none" stroke={ring} strokeWidth="3" />
      <circle cx="48" cy="48" r="18" fill="none" stroke={ring} strokeWidth="3" />
      <path d="M48 48 L48 19 A29 29 0 0 1 73.1 33.5 Z" fill={fg} fillOpacity="0.22" />
      <line x1="48" y1="48" x2="73.1" y2="33.5" stroke={fg} strokeWidth="4" strokeLinecap="round" />
      <circle cx="48" cy="48" r="5" fill={fg} />
      <circle cx="62" cy="35" r="3.6" fill={fg} />
    </svg>
  );
}

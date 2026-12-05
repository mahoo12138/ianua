import type { SVGProps } from "react";
import { cn } from "@/lib/utils";

export function BrandMark({ className, ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      aria-hidden="true"
      className={cn("size-6 shrink-0 text-primary", className)}
      fill="none"
      viewBox="0 0 64 64"
      {...props}
    >
      <circle cx="32" cy="16.49" fill="currentColor" r="8.45" />
      <path
        d="M32 29.43L46.61 21.29A9.00 9.00 0 0 1 60.00 29.15V50.12A5.84 5.84 0 0 1 51.32 55.22L37.09 47.29L36.88 45.71A7.08 7.08 0 1 0 27.12 45.71L26.91 47.29L12.68 55.22A5.84 5.84 0 0 1 4.00 50.12V29.15A9.00 9.00 0 0 1 17.39 21.29Z"
        fill="currentColor"
      />
    </svg>
  );
}

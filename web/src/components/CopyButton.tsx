import { CheckIcon, CopyIcon } from "lucide-react";
import { useState } from "react";
import { Button, type ButtonProps } from "@/components/ui/button";
import { toastManager } from "@/components/ui/toast";
import { useI18n } from "@/lib/i18n";

interface CopyButtonProps extends Omit<ButtonProps, "onClick"> {
  value: string;
  label?: string;
}

export function CopyButton({
  value,
  label,
  variant = "ghost",
  size = "sm",
  ...props
}: CopyButtonProps) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      toastManager.add({ title: t("common.copied"), type: "success" });
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      toastManager.add({ title: t("errors.internal_error"), type: "error" });
    }
  };

  return (
    <Button onClick={handleCopy} size={size} variant={variant} {...props}>
      {copied ? <CheckIcon /> : <CopyIcon />}
      {label !== undefined ? (copied ? t("common.copied") : label) : copied ? t("common.copied") : t("common.copy")}
    </Button>
  );
}

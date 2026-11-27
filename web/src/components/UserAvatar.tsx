import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { cn } from "@/lib/utils";

interface UserAvatarProps {
  name?: string;
  email?: string;
  picture?: string;
  className?: string;
}

export function UserAvatar({ name, email, picture, className }: UserAvatarProps) {
  const label = (name?.trim() || email?.trim() || "?").charAt(0).toUpperCase();
  const safePic =
    picture && (picture.startsWith("http://") || picture.startsWith("https://"))
      ? picture
      : undefined;

  return (
    <Avatar className={cn("bg-muted text-foreground", className)}>
      {safePic && (
        <AvatarImage alt={name || email || ""} referrerPolicy="no-referrer" src={safePic} />
      )}
      <AvatarFallback>{label}</AvatarFallback>
    </Avatar>
  );
}

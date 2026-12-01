import { notFound } from "next/navigation";

// Any other path under a realm (/r/<realm>/nope): its not-found page, which
// shows inside the console (header and menus) instead of the bare global one.
export default function UnknownPage() {
  notFound();
}

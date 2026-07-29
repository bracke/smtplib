--  Smtplib.Network.Resolution -- the backend-neutral name resolver interface
--  and its bounded result list (section 14).
--
--  A Resolver turns a host name into an explicit, bounded list of socket
--  addresses. It performs forward resolution only (A and AAAA); reverse DNS is
--  never done here. The result count is bounded twice over: by the compile-time
--  ceiling of the list type and by the caller's Max_Dns_Results limit, whichever
--  is smaller, so a hostile or misconfigured name server can never drive
--  unbounded work. Family preference orders the returned addresses but does not
--  by itself exclude a family.
--
--  The interface is limited and stateless; the concrete resolver (a real DNS
--  backend, or a test fixture) implements it. Resolution honours the deadline
--  and cancellation carried by the operation context.
with Smtplib.Network.Clocks;

package Smtplib.Network.Resolution is

   pragma Preelaborate;

   --  The compile-time ceiling on addresses a single result list stores. The
   --  effective bound is the smaller of this and Max_Dns_Results.
   Max_Resolved_Addresses : constant := 32;

   subtype Address_Count is Natural range 0 .. Max_Resolved_Addresses;

   --  A bounded, immutable list of resolved socket addresses in resolver order.
   type Resolved_Addresses is private;

   --  The empty result list.
   Empty_Addresses : constant Resolved_Addresses;

   --  How many addresses the list holds.
   --  @param List The list to measure.
   --  @return The address count.
   function Count (List : Resolved_Addresses) return Address_Count;

   --  Whether appending another address would exceed the ceiling.
   --  @param List The list to test.
   --  @return True when the list is at capacity.
   function Is_Full (List : Resolved_Addresses) return Boolean;

   --  Return a copy of List with Item appended. If the list is full the item is
   --  dropped and the list is returned unchanged (it stays bounded).
   --  @param List The list to extend.
   --  @param Item The socket address to append.
   --  @return A copy with Item appended when there is room.
   function Append
     (List : Resolved_Addresses; Item : Socket_Address) return Resolved_Addresses;

   --  The address at Index (one-based, in resolver order).
   --  @param List The list to read.
   --  @param Index The one-based position.
   --  @return The socket address stored at Index.
   function Element
     (List : Resolved_Addresses; Index : Positive) return Socket_Address
     with Pre => Index <= Count (List);

   ---------------------------------------------------------------------------
   --  Resolver interface
   ---------------------------------------------------------------------------

   --  The outcome of a resolution.
   type Resolve_Status is
     (Resolved,          --  Addresses (possibly empty for a valid empty answer).
      Name_Not_Found,    --  The name definitively does not resolve.
      Resolve_Timed_Out, --  The operation deadline was reached.
      Resolve_Cancelled, --  Cancellation was requested.
      Resolve_Failed);   --  The resolver backend failed.

   --  A name-to-address resolver. Forward resolution only; never reverse DNS.
   type Resolver is limited interface;

   --  Resolve Host into a bounded, family-ordered address list.
   --  @param This The resolver, which may update internal caches in place.
   --  @param Host The host name to resolve.
   --  @param Preference The family ordering preference.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Addresses The resolved addresses (empty on any non-Resolved status).
   --  @param Status The resolution outcome.
   procedure Resolve
     (This       : in out Resolver;
      Host       : Host_Name;
      Preference : Family_Preference;
      Context    : Clocks.Operation_Context;
      Addresses  : out Resolved_Addresses;
      Status     : out Resolve_Status) is abstract;

private

   type Address_Storage is
     array (Positive range 1 .. Max_Resolved_Addresses) of Socket_Address;

   type Resolved_Addresses is record
      Count : Address_Count   := 0;
      Items : Address_Storage := [others => <>];
   end record;

   Empty_Addresses : constant Resolved_Addresses :=
     (Count => 0, Items => [others => <>]);

   function Count (List : Resolved_Addresses) return Address_Count is
     (List.Count);

   function Is_Full (List : Resolved_Addresses) return Boolean is
     (List.Count = Max_Resolved_Addresses);

   function Element
     (List : Resolved_Addresses; Index : Positive) return Socket_Address is
     (List.Items (Index));

end Smtplib.Network.Resolution;

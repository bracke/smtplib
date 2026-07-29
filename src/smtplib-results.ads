--  Smtplib.Results -- named per-operation results and the warning model
--  (section 8).
--
--  The library never models a substantial operation as returning only Boolean.
--  Instead each operation returns a named result that, on failure, carries a
--  structured Errors.Error and, on success, carries the operation's own value.
--  Value accessors are guarded by preconditions requiring success, so a failed
--  result can never silently yield a default (invariant CORE-001).
--
--  The reusable pattern is the generic Operation_Result, parameterized by the
--  success value type. Later layers instantiate it (or declare their own
--  concrete result records) to obtain a named result type per operation; two
--  concrete instantiations here prove the pattern.
--
--  Warnings are distinct from errors: a warning does not make an operation
--  fail. A bounded Warning_List rides alongside any result (invariant
--  CORE-003).
with Smtplib.Errors;
with Smtplib.Text;

package Smtplib.Results is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Warnings
   ---------------------------------------------------------------------------

   --  A non-fatal condition worth surfacing to the caller (section 8). All
   --  eleven kinds.
   type Warning_Kind is
     (Compatibility_Mode_Used,
      Helo_Fallback_Used,
      Unknown_Capability_Ignored,
      Dsn_Options_Omitted,
      Exact_Size_Unavailable,
      Tls_Verification_Disabled,
      Insecure_Authentication_Enabled,
      Partial_Recipient_Rejection,
      Session_Not_Reusable,
      Nonstandard_Server_Behavior,
      Diagnostic_Callback_Disabled);

   --  Longest stored warning detail, in characters.
   Max_Warning_Detail : constant := 200;

   --  Most warnings a single Warning_List may hold.
   Max_Warnings : constant := 32;

   subtype Warning_Count is Natural range 0 .. Max_Warnings;

   --  A single warning: a stable kind and an optional locale-neutral detail.
   type Warning is private;

   --  Construct a warning.
   --  @param Kind The warning classification.
   --  @param Detail Optional locale-neutral detail; truncated to its capacity.
   --  @return The constructed warning.
   function Make_Warning
     (Kind   : Warning_Kind;
      Detail : String := "") return Warning;

   --  The warning classification.
   --  @param Item The warning to inspect.
   --  @return The warning kind.
   function Kind (Item : Warning) return Warning_Kind;

   --  The optional detail text.
   --  @param Item The warning to inspect.
   --  @return The stored detail (empty when none was given).
   function Detail (Item : Warning) return String;

   --  A bounded, immutable list of warnings.
   type Warning_List is private;

   --  The empty warning list.
   No_Warnings : constant Warning_List;

   --  How many warnings the list holds.
   --  @param List The list to measure.
   --  @return The warning count.
   function Length (List : Warning_List) return Warning_Count;

   --  Whether the list is at capacity.
   --  @param List The list to test.
   --  @return True when appending more would drop the new warning.
   function Is_Full (List : Warning_List) return Boolean;

   --  Return a copy of List with Item appended. If the list is full the item
   --  is dropped and the list is returned unchanged (it stays bounded).
   --  @param List The list to extend.
   --  @param Item The warning to append.
   --  @return A copy with Item appended when there is room.
   function Append (List : Warning_List; Item : Warning) return Warning_List;

   --  The warning at Index.
   --  @param List The list to read.
   --  @param Index The one-based position.
   --  @return The warning stored at Index.
   function Element (List : Warning_List; Index : Positive) return Warning
     with Pre => Index <= Length (List);

   ---------------------------------------------------------------------------
   --  The generic operation result
   ---------------------------------------------------------------------------

   generic
      type Success_Value is private;
   package Operation_Result is

      --  The outcome of one operation: either a success carrying a value or a
      --  failure carrying a structured error. Warnings ride alongside either.
      type Result is private;

      --  A successful result.
      --  @param Value The operation's success value.
      --  @param Warnings Any warnings gathered during the operation.
      --  @return A success result carrying Value.
      function Success
        (Value    : Success_Value;
         Warnings : Warning_List := No_Warnings) return Result;

      --  A failed result.
      --  @param Error The structured error describing the failure.
      --  @param Warnings Any warnings gathered before the failure.
      --  @return A failure result carrying Error.
      function Failure
        (Error    : Errors.Error;
         Warnings : Warning_List := No_Warnings) return Result;

      --  Whether the result is a success.
      --  @param R The result to inspect.
      --  @return True when R carries a value.
      function Is_Success (R : Result) return Boolean;

      --  Whether the result is a failure.
      --  @param R The result to inspect.
      --  @return True when R carries an error.
      function Is_Failure (R : Result) return Boolean;

      --  The success value. Only valid when Is_Success (R).
      --  @param R The result to read.
      --  @return The carried success value.
      function Value (R : Result) return Success_Value
        with Pre => Is_Success (R);

      --  The failure error. Only valid when Is_Failure (R).
      --  @param R The result to read.
      --  @return The carried structured error.
      function Error (R : Result) return Errors.Error
        with Pre => Is_Failure (R);

      --  The warnings carried alongside the result.
      --  @param R The result to read.
      --  @return The warning list (possibly empty).
      function Warnings (R : Result) return Warning_List;

   private

      type Result (Ok : Boolean := False) is record
         Notes : Warning_List;
         case Ok is
            when True =>
               The_Value : Success_Value;
            when False =>
               The_Error : Errors.Error;
         end case;
      end record;

   end Operation_Result;

   --  Concrete instantiations proving the pattern live in the child package
   --  Smtplib.Results.Common; a generic cannot be instantiated in the same
   --  spec that declares it, before its body is seen.

private

   package Details is new Smtplib.Text.Bounded (Max_Warning_Detail);

   type Warning is record
      Kind   : Warning_Kind := Nonstandard_Server_Behavior;
      Detail : Details.Bounded_String := Details.Empty;
   end record;

   type Warning_Array is array (Positive range 1 .. Max_Warnings) of Warning;

   type Warning_List is record
      Count : Warning_Count := 0;
      Items : Warning_Array := [others => <>];
   end record;

   No_Warnings : constant Warning_List :=
     (Count => 0, Items => [others => <>]);

end Smtplib.Results;

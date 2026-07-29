--  Smtplib.Text -- bounded, immutable text storage for the foundational layer.
--
--  Structured errors, warnings, and diagnostic events all carry short pieces of
--  locale-neutral text (message keys, argument names and values, context). This
--  package supplies a single generic bounded string with a fixed compile-time
--  capacity so those values are bounded by construction (invariant CORE-003):
--  no unbounded container is used on any input-driven path.
--
--  The type is immutable in use -- values are constructed once and read; there
--  are no in-place mutators. Overlong input is either rejected by a caller
--  precondition (Of_String) or truncated deterministically (Clamp), never
--  silently grown.
package Smtplib.Text is

   pragma Preelaborate;

   generic
      Capacity : Positive;
   package Bounded is

      --  The valid length range for a value of this capacity.
      subtype Length_Type is Natural range 0 .. Capacity;

      --  A bounded, immutable string of at most Capacity characters.
      type Bounded_String is private;

      --  The empty bounded string.
      Empty : constant Bounded_String;

      --  The number of characters currently stored.
      --  @param Item The value to measure.
      --  @return The stored length.
      function Length (Item : Bounded_String) return Length_Type;

      --  Whether the value stores no characters.
      --  @param Item The value to test.
      --  @return True when Item has length zero.
      function Is_Empty (Item : Bounded_String) return Boolean;

      --  The stored characters as an ordinary String.
      --  @param Item The value to render.
      --  @return The stored characters (length Length (Item)).
      function To_String (Item : Bounded_String) return String;

      --  Store Text exactly. The caller guarantees Text fits.
      --  @param Text The characters to store (at most Capacity long).
      --  @return A bounded value holding Text.
      function Of_String (Text : String) return Bounded_String
        with Pre => Text'Length <= Capacity;

      --  Store Text, truncating to Capacity characters if it is too long.
      --  @param Text The characters to store.
      --  @return A bounded value holding at most the first Capacity characters.
      function Clamp (Text : String) return Bounded_String;

      --  Value equality over the stored characters (padding is ignored).
      --  @param Left The first value.
      --  @param Right The second value.
      --  @return True when both hold the same characters.
      overriding function "=" (Left, Right : Bounded_String) return Boolean;

   private

      type Bounded_String is record
         Length : Length_Type := 0;
         Data   : String (1 .. Capacity) := [others => ' '];
      end record;

      Empty : constant Bounded_String :=
        (Length => 0, Data => [others => ' ']);

      function Length (Item : Bounded_String) return Length_Type is
        (Item.Length);

      function Is_Empty (Item : Bounded_String) return Boolean is
        (Item.Length = 0);

      function To_String (Item : Bounded_String) return String is
        (Item.Data (1 .. Item.Length));

      function Of_String (Text : String) return Bounded_String is
        (Length => Text'Length,
         Data   => Text & [1 .. Capacity - Text'Length => ' ']);

      function Clamp (Text : String) return Bounded_String is
        (if Text'Length <= Capacity then Of_String (Text)
         else Of_String (Text (Text'First .. Text'First + Capacity - 1)));

      overriding function "=" (Left, Right : Bounded_String) return Boolean is
        (Left.Length = Right.Length
         and then Left.Data (1 .. Left.Length) = Right.Data (1 .. Right.Length));

   end Bounded;

end Smtplib.Text;

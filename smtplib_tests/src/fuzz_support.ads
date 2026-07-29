--  Fuzz_Support -- a small, self-contained, DETERMINISTIC fuzzing toolkit for
--  the smtplib parser targets (section 52).
--
--  Everything here is reproducible: the pseudo-random generator is a seeded
--  xorshift64* with NO operating-system randomness, so a run is a pure function
--  of the fixed seed list (Prng_Seeds) and the seed corpus. Nothing sleeps and
--  nothing allocates on the heap. Mutations are bounded (Max_Fuzz_Len), so a
--  parser target can never be handed an unbounded input by the harness itself.
--
--  The seed list is recorded, alongside the per-target seed inputs, in
--  smtplib_tests/tests/fixtures/hostile/fuzz_seeds.md so any failure is
--  reproducible from the documented seeds. Minimize shrinks a failing input to a
--  minimal reproducer for a regression fixture.
with Interfaces;
with Smtplib;

package Fuzz_Support is

   use Smtplib;

   --  The hard ceiling on any mutated input the harness produces. A parser must
   --  stay bounded well below this; the harness never itself grows without end.
   Max_Fuzz_Len : constant := 2_048;

   ---------------------------------------------------------------------------
   --  Deterministic pseudo-random generator (xorshift64*)
   ---------------------------------------------------------------------------

   --  A reproducible generator. Seeded from a fixed integer; the same seed
   --  always yields the same sequence. No OS entropy is ever consulted.
   type Generator is private;

   --  A generator seeded from a fixed value (never zero internally).
   --  @param Seed The fixed seed.
   --  @return The seeded generator.
   function Make_Generator (Seed : Interfaces.Unsigned_64) return Generator;

   --  The next 64-bit value in the sequence.
   --  @param Gen The generator, advanced in place.
   --  @param Value The next pseudo-random value.
   procedure Next_U64
     (Gen : in out Generator; Value : out Interfaces.Unsigned_64);

   --  The next pseudo-random octet.
   --  @param Gen The generator, advanced in place.
   --  @return A pseudo-random octet.
   function Next_Byte (Gen : in out Generator) return Octet;

   --  A pseudo-random integer in Lo .. Hi.
   --  @param Gen The generator, advanced in place.
   --  @param Lo The inclusive lower bound.
   --  @param Hi The inclusive upper bound.
   --  @return A value in Lo .. Hi.
   function Next_Range
     (Gen : in out Generator; Lo, Hi : Natural) return Natural
     with Pre  => Lo <= Hi,
          Post => Next_Range'Result in Lo .. Hi;

   ---------------------------------------------------------------------------
   --  Mutation kinds
   ---------------------------------------------------------------------------

   --  The mutation families applied to a seed input (section 52).
   type Mutation_Kind is
     (Bit_Flip,        --  flip one bit of one octet
      Byte_Insert,     --  insert one octet at a random position
      Byte_Delete,     --  delete one octet
      Truncate,        --  cut the input at a random length
      Duplicate,       --  duplicate a random run
      Length_Corrupt,  --  overwrite an octet with a length-like boundary value
      Control_Inject,  --  inject an ASCII control octet
      Nul_Inject,      --  inject a NUL octet
      Over_Length,     --  amplify to a large (still bounded) length
      Boundary_Sub,    --  substitute a boundary value (0, 127, 128, 255, '@')
      Crlf_Mutate);    --  insert or corrupt a CR / LF

   --  Apply one mutation to Input, returning a bounded result. Deterministic in
   --  (Input, Kind, Gen).
   --  @param Input The seed (or previously mutated) octets.
   --  @param Kind The mutation family to apply.
   --  @param Gen The generator, advanced in place.
   --  @return The mutated octets (never longer than Max_Fuzz_Len).
   function Mutate
     (Input : Octet_Array; Kind : Mutation_Kind; Gen : in out Generator)
      return Octet_Array
     with Post => Mutate'Result'Length <= Max_Fuzz_Len;

   ---------------------------------------------------------------------------
   --  Conversions and diagnostics
   ---------------------------------------------------------------------------

   --  The octets of a String, one octet per character.
   function To_Octets (S : String) return Octet_Array;

   --  A String of Data's octets, one character per octet (Latin-1).
   function To_Str (Data : Octet_Array) return String;

   --  A hex rendering of Data, for a reproducer in a failure message.
   function Hex (Data : Octet_Array) return String;

   ---------------------------------------------------------------------------
   --  Minimization
   ---------------------------------------------------------------------------

   --  A property predicate over an input: True when the input still exhibits the
   --  behaviour being minimized (for example, still triggers a bug).
   type Input_Predicate is access function (Data : Octet_Array) return Boolean;

   --  Shrink Input to a locally minimal input still satisfying Pred (greedy
   --  one-octet-at-a-time delta minimization). Bounded and deterministic. When
   --  Pred never holds for a smaller input, Input is returned unchanged.
   --  @param Input The (failing) input to minimize.
   --  @param Pred The property to preserve while shrinking.
   --  @return A minimal input still satisfying Pred.
   function Minimize
     (Input : Octet_Array; Pred : Input_Predicate) return Octet_Array
     with Pre => Pred /= null;

   ---------------------------------------------------------------------------
   --  The fixed seed list (recorded in tests/fixtures/hostile/fuzz_seeds.md)
   ---------------------------------------------------------------------------

   --  The FIXED PRNG seeds the default campaign uses. Changing this list changes
   --  which inputs are explored; it is documented so any failure reproduces.
   Prng_Seeds : constant array (1 .. 8) of Interfaces.Unsigned_64 :=
     [16#9E3779B97F4A7C15#,
      16#243F6A8885A308D3#,
      16#13198A2E03707344#,
      16#A4093822299F31D0#,
      16#082EFA98EC4E6C89#,
      16#452821E638D01377#,
      16#BE5466CF34E90C6C#,
      16#C0AC29B7C97C50DD#];

private

   type Generator is record
      State : Interfaces.Unsigned_64 := 16#853C49E6748FEA9B#;
   end record;

end Fuzz_Support;

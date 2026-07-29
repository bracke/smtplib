--  Smtplib.Network -- bodies for the socket-address and endpoint constructors
--  and their non-trivial renderings. Everything here is pure value construction;
--  no backend, no state.

package body Smtplib.Network is

   --  Lowercase hexadecimal digit for a nibble value 0 .. 15.
   function Hex_Digit (N : Natural) return Character is
     (if N < 10 then Character'Val (Character'Pos ('0') + N)
      else Character'Val (Character'Pos ('a') + (N - 10)));

   --  A decimal image of a small non-negative number, no leading blank.
   function Decimal (N : Natural) return String is
      Image : constant String := Natural'Image (N);
   begin
      return Image (Image'First + 1 .. Image'Last);
   end Decimal;

   ---------------------------------------------------------------------------

   function Make_IPv4_Address
     (A, B, C, D : Octet; Port : Port_Number) return Socket_Address is
   begin
      return
        (Fam   => IPv4,
         Bytes => [1 => A, 2 => B, 3 => C, 4 => D, others => 0],
         Prt   => Port);
   end Make_IPv4_Address;

   function Make_IPv6_Address
     (Bytes : Octet_Array; Port : Port_Number) return Socket_Address
   is
      Store : Address_Octets := [others => 0];
      Index : Positive := 1;
   begin
      for B of Bytes loop
         Store (Index) := B;
         Index := Index + 1;
      end loop;
      return (Fam => IPv6, Bytes => Store, Prt => Port);
   end Make_IPv6_Address;

   function Address_Literal (SA : Socket_Address) return String is
   begin
      case SA.Fam is
         when IPv4 =>
            return
              Decimal (Natural (SA.Bytes (1))) & "."
              & Decimal (Natural (SA.Bytes (2))) & "."
              & Decimal (Natural (SA.Bytes (3))) & "."
              & Decimal (Natural (SA.Bytes (4)));
         when IPv6 =>
            declare
               Result : String (1 .. 39) := [others => ':'];
               Cursor : Positive := 1;

               procedure Emit (C : Character) is
               begin
                  Result (Cursor) := C;
                  Cursor := Cursor + 1;
               end Emit;
            begin
               for Group in 0 .. 7 loop
                  if Group > 0 then
                     Emit (':');
                  end if;
                  declare
                     Hi : constant Octet := SA.Bytes (Group * 2 + 1);
                     Lo : constant Octet := SA.Bytes (Group * 2 + 2);
                  begin
                     Emit (Hex_Digit (Natural (Hi) / 16));
                     Emit (Hex_Digit (Natural (Hi) mod 16));
                     Emit (Hex_Digit (Natural (Lo) / 16));
                     Emit (Hex_Digit (Natural (Lo) mod 16));
                  end;
               end loop;
               return Result (1 .. Cursor - 1);
            end;
      end case;
   end Address_Literal;

   ---------------------------------------------------------------------------

   function Make_Endpoint
     (Host            : String;
      Port            : Port_Number;
      Security        : Connection_Security;
      Ehlo            : String;
      Tls_Server_Name : String := "") return Endpoint is
   begin
      return
        (Host_V   => Host_Text.Of_String (Host),
         Port_V   => Port,
         Security => Security,
         Ehlo_V   => Ehlo_Text.Of_String (Ehlo),
         Tls_Name => Server_Text.Of_String (Tls_Server_Name));
   end Make_Endpoint;

   function Endpoint_Tls_Server_Name (E : Endpoint) return String is
   begin
      if Server_Text.Is_Empty (E.Tls_Name) then
         return Host_Text.To_String (E.Host_V);
      else
         return Server_Text.To_String (E.Tls_Name);
      end if;
   end Endpoint_Tls_Server_Name;

end Smtplib.Network;

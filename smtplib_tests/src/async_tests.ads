with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  ASYNC-* -- asynchronous submission (section 40): the bounded executor of
--  owned worker tasks draining a bounded queue, each running the SYNCHRONOUS
--  Submission.Submit (ASYNC-001); handles reaching a terminal state under
--  success, a scripted 5xx failure, cancellation of a queued job, a contained
--  worker-side exception, and deterministic shutdown (ASYNC-002); and bounded
--  backpressure when the queue is full (ASYNC-003). Ownership of a sealed message
--  transfers to the executor; nothing aliases the caller stack. Synchronization
--  is explicit (Wait, protected events) -- never sleeps.
package Async_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Async_Tests;

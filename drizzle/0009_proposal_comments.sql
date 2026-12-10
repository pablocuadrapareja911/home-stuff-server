-- 0009: comentarios en las propuestas del planificador (v1.0.34).
CREATE TABLE "proposal_comments" (
	"id" serial PRIMARY KEY NOT NULL,
	"proposal_id" integer NOT NULL REFERENCES "meal_proposals" ("id"),
	"member_id" integer NOT NULL REFERENCES "members" ("id"),
	"text" text NOT NULL,
	"created_at" timestamp NOT NULL
);
--> statement-breakpoint
CREATE INDEX "proposal_comments_proposal_idx" ON "proposal_comments" ("proposal_id");

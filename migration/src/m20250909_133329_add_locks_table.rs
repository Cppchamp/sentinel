use crate::ColumnRef::Column;
use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Replace the sample below with your own migration scripts
        manager
            .create_table(
                Table::create()
                    .table(Locks::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(Locks::Ino)
                            .big_unsigned()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(Locks::DateCreated).big_unsigned().not_null())
                    .col(
                        ColumnDef::new(Locks::SecurityDescriptor)
                            .binary()
                            .not_null(),
                    )
                    .col(ColumnDef::new(Locks::Password).string())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(Locks::Table).to_owned())
            .await
    }
}

#[derive(DeriveIden)]
enum Locks {
    Table,
    Ino,
    DateCreated,
    SecurityDescriptor,
    Password,
}

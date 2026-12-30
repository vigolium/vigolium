import {
  CellStyleModule,
  ClientSideRowModelModule,
  ColumnApiModule,
  EventApiModule,
  ExternalFilterModule,
  ModuleRegistry,
  RowApiModule,
  RowAutoHeightModule,
  RowSelectionModule,
} from 'ag-grid-community';

// Only the modules the tables use: AllCommunityModule adds ~345 KB. A new grid
// feature (column filters, pagination, editing, tooltips) needs its module here.
let registered = false;

export function registerAgGrid() {
  if (!registered) {
    ModuleRegistry.registerModules([
      ClientSideRowModelModule,
      RowSelectionModule,
      ExternalFilterModule,
      CellStyleModule,
      RowAutoHeightModule,
      RowApiModule,
      ColumnApiModule,
      EventApiModule,
    ]);
    registered = true;
  }
}
